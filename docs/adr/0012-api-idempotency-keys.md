# ADR-0012: API Idempotency Keys

* **Status:** Accepted and implemented in 2.0.0 (delivered in the 2.0.0 runtime tree; see the claim matrix and named tests)
* **Date:** 2026-11-28
* **Deciders:** sito core team
* **Consulted:** API/UI review, security review, HA/operations review, 2.0 release planning
* **Informed:** All contributors

## Context

The `/api/v2` administration API is not idempotent. A client that loses the
response to a mutating request (timeout, connection reset, proxy restart, browser
retry, or a client-side automatic retry) cannot safely send it again: a retry
can create a second client entry, append a rewrite twice, start a second filter
refresh, or apply a configuration change twice. This is a real operational
failure, not a theoretical one: the API is used by the web UI, scripts and
external automation, and the UI already has to disable buttons and hope the
request completed.

The current API has request IDs for tracing, but a request ID is generated per
attempt. It does not let the server recognize that two HTTP requests are the
same logical operation. Authentication sessions and API tokens identify the
caller but say nothing about retry intent. Optimistic concurrency (`If-Match`,
resource versions) is useful for updates, but it does not cover creates,
deletes, refreshes or configuration applies, and it does not let a client
recover the original success response.

The 2.0 program therefore adds a standard `Idempotency-Key` request header to a
small allowlist of non-secret mutating `/api/v2` endpoints. The design has to
work on a single node, must not move secrets into a new store, and must be
honest about HA: the API runs only on the writable master, and the replay store
is node-local.

### Relationship to existing stores

`sito-stats` owns `stats.db`, including the detailed query log and hourly
rollups. That database is large, retention-managed, backed up separately, and
versioned by the stats schema. Putting API replay records there would couple API
correctness to query-log retention, backups and the 1.9/2.0 stats schema, and
would put response bodies next to query data. The idempotency store is therefore
a separate SQLite database in the server data directory.

The HA state files (`ha_state.toml`, `ha_watermark.toml`) are signed/versioned
replay guards for configuration replication. They are not a general-purpose
key-value store, are not written on the API request path, and must not be used
for this purpose.

## Decision

1. **Accept `Idempotency-Key` on an allowlist of non-secret mutating
   `/api/v2` endpoints.** The header is optional. A request without it behaves
   exactly as today.
2. **Scope every key to `(principal, method, path)`.** A key from one account
   cannot replay or block another account's request, and the same key on a
   different method or path is a different operation.
3. **Persist pending, completed and unknown-outcome records in a separate
   SQLite database, `server.data_dir/idempotency.db`, mode `0600`.** It is not
   `stats.db`, is not part of the stats schema, and does not change stats schema
   v2.
4. **Replay the original response for the same key and same request.** Store
   the status, a safe subset of response headers, and the response body, and
   return them without executing the handler again.
5. **Reject a reused key with a different request body.** Return
   `409 idempotency_key_reused`; do not execute the new request.
6. **Reject a concurrent request while the first is in progress.** Return
   `409 idempotency_in_progress` with `Retry-After`; do not execute a second
   copy.
7. **Expire records after `web.idempotency_ttl_hours` (default 24 h) and bound
   the store with `web.idempotency_max_entries` (default 10 000).**
8. **Never rerun a request whose outcome is unknown.** A completion-store commit
   failure, a handler 5xx or an expired pending lease records `unknown`; the
   same key returns `409 idempotency_unknown` and is not executed again until
   the TTL. Cleanup promotes stale pending rows to `unknown`; it never deletes a
   pending/unknown row to retry it.
9. **Never store credentials or re-authentication material.** No
   `Authorization`, `Cookie`, `Set-Cookie`, `X-Reauth-Token` or equivalent is
   written to the database, the response replay or a log line.
10. **Keep the store node-local.** It is not replicated. The API is master-only,
    so a failover can lose replay state; this is documented as per-node
    idempotency, not a cluster-wide exactly-once guarantee.
11. **Roll out through the endpoint allowlist and a kill switch.** The initial
    allowlist is deliberately narrow; token/user/authentication creation is
    excluded. `web.idempotency_enabled` (default `true` in 2.0.0) disables
    keyed processing without disabling the API.

## Header contract

```http
POST /api/v2/rewrites HTTP/1.1
Authorization: Bearer <token>
Content-Type: application/json
Idempotency-Key: 3f1c0a0e-8f0d-4a4c-9f7f-2f6a1d0b9c11

{"domain":"example.test","answer":"192.0.2.10"}
```

- The value is 8–255 characters from `[A-Za-z0-9._:-]`. A UUID is recommended
  but not required. Leading and trailing whitespace is trimmed; any other
  character (including an interior space) is rejected.
- An empty, malformed or over-long value is `400 invalid_idempotency_key`.
- The header is case-insensitive as an HTTP field name; its value is
  case-sensitive and stored as an opaque string (a key is not a secret, but it
  is not normalized beyond the length/character check).
- Multiple `Idempotency-Key` headers are `400 invalid_idempotency_key`; there is
  no "first value wins".
- On an endpoint outside the allowlist, the header is ignored and the request
  executes normally. This is deliberate: a client-wide header must not break
  login, token creation, user management or other excluded flows. The OpenAPI
  operation list is the contract; the server does not accept a key merely
  because a client sent one.
- The header is accepted on the allowlisted methods only. A `GET`, `HEAD`,
  `OPTIONS` or other safe method never consumes, creates or replays a record,
  even if the header is present.

## Scope and request identity

The lookup key is:

```text
(principal, method, path, idempotency_key)
```

- `principal` is the authenticated principal's stable identifier
  (`user:<uuid>` for a session or an API token owned by that account; an
  ownerless API token uses `token:<id>`). The raw session cookie, bearer token,
  username, IP address and User-Agent are not part of the scope. A token
  rotation by the same account therefore keeps the same scope; a different
  account with the same key is independent.
- `method` is the uppercase HTTP method.
- `path` is the normalized request path after the router's trailing-slash
  normalization, with concrete resource identifiers (for example
  `/api/v2/clients/kids-tablet`), not the route template. The query string is
  not part of the scope key; no allowlisted endpoint uses query parameters to
  change the meaning of a mutation.
- The request fingerprint, used only for the same-key/different-body check, is
  `BLAKE3(method || "\n" || path || "\n" || canonical_query || "\n" ||
  canonical_body)`. The body is hashed, never stored. `canonical_query` is the
  query string with parameters sorted by name and value; allowlisted endpoints
  do not rely on query order. JSON bodies are hashed as received (the server
  does not re-serialize them), so clients must send byte-identical bodies on a
  retry; a semantically equal JSON document with different whitespace is a
  different body and is rejected as `idempotency_key_reused`.

The fingerprint deliberately excludes the authentication credential and
transport metadata. It includes the concrete path so a key cannot replay a
mutation against a different resource.

## Allowlist

The first implementation allowlist (WP-A / T2) contains only non-secret
mutating endpoints whose success response is a small JSON document and whose
retry is meaningful:

| Method | Path | Notes |
|---|---|---|
| `PUT` | `/api/v2/config` | Full validated configuration apply; response is a message/status, not the config document. |
| `POST` | `/api/v2/rewrites` | Create a rewrite. |
| `PUT` | `/api/v2/rewrites/{id}` | Replace a rewrite. |
| `DELETE` | `/api/v2/rewrites/{id}` | Delete a rewrite. |
| `POST` | `/api/v2/clients/groups` | Create a client group. |
| `PUT` | `/api/v2/clients/groups/{name}` | Replace a client group. |

All `/api/v2/filtering/lists` operations are **excluded** from the first
allowlist. Their response is a `FilterListDto`, which echoes the configured
`url`; a filter-list URL can contain credentials or a private token in its
userinfo or query string. Storing that body would put those values in
`idempotency.db` and in every replay. A later revision may add them only with a
redacted replay body (for example `url` replaced by its scheme/host or a hash),
a test that proves no credential is persisted, and an explicit security review.
For 2.0.0 they stay out, including delete: the first allowlist is intentionally
limited to the routes above.

The following are **not** in the first allowlist:

- `POST /api/v2/auth/login`, `POST /api/v2/auth/logout`,
  `POST /api/v2/auth/reauth`, `POST /api/v2/auth/totp/verify`,
  `POST /api/v2/auth/totp/setup`, `POST /api/v2/auth/totp/enable`,
  `POST /api/v2/auth/totp/disable` and `POST /api/v2/auth/change-password`:
  authentication flows carry credentials, sessions and re-authentication
  tickets; a replay store must not become a credential cache.
- `POST /api/v2/auth/tokens`, `DELETE /api/v2/auth/tokens/{id}`,
  `POST /api/v2/auth/users`, `PUT /api/v2/auth/users/{username}` and
  `DELETE /api/v2/auth/users/{username}`: token and user creation is excluded
  from the first allowlist even though the request bodies are not secrets,
  because the responses can contain one-time tokens and because user/token
  lifecycle changes need their own replay/audit review.
- `GET /api/v2/config/backup` and `POST /api/v2/config/restore/confirm`: a
  backup body can contain an entire configuration document, and a restore is
  destructive; they are a separate decision. They are safe methods or excluded
  from the first rollout.
- `POST /api/v2/upstream/test`: the caller supplies arbitrary `servers`, and the
  response echoes `server` and `error`. A server value can be
  `https://user:pass@host/...` or a token-bearing URL, so the response is not
  non-secret. Excluding the endpoint is simpler and safer than trying to redact
  every echoed field. A request with an `Idempotency-Key` is passed through
  normally and stores no row; if validation rejects the credential URL before
  the handler, it still stores no row.
- `GET` endpoints, streaming endpoints, and any endpoint whose response is not a
  bounded JSON document.

The first implementation deliberately stops at the table above. Client entry
create/update/delete, config reload, all filtering-list endpoints, filter
refresh/rules, integration list refresh, query-log clear, upstream test,
upstream replacement and HA resync are useful future candidates, but each
needs its own side-effect/replay review before it joins the allowlist. They are
not part of WP-A.

The allowlist is a code constant, not a configuration key. Adding an endpoint
requires this ADR to be amended (or a follow-up ADR) and the OpenAPI contract,
tests and security review to be updated together.

## Store

### Location and shape

`server.data_dir/idempotency.db` is a separate SQLite database:

```sql
CREATE TABLE IF NOT EXISTS idempotency_keys (
    principal     TEXT    NOT NULL,  -- user:<uuid>, never a credential
    method        TEXT    NOT NULL,  -- uppercase
    path          TEXT    NOT NULL,  -- normalized concrete path
    idem_key      TEXT    NOT NULL,  -- opaque client value
    fingerprint   TEXT    NOT NULL,  -- BLAKE3 hex of method/path/query/body
    state         TEXT    NOT NULL,  -- 'pending' | 'completed' | 'unknown'
    status        INTEGER,           -- HTTP status when completed
    headers_json  TEXT,              -- allowlisted safe headers only
    body          BLOB,              -- capped response body
    created_unix  INTEGER NOT NULL,  -- pending lease start
    completed_unix INTEGER,
    unknown_unix  INTEGER,           -- when the outcome became unknown
    expires_unix  INTEGER NOT NULL,
    PRIMARY KEY (principal, method, path, idem_key)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idempotency_keys_expiry
    ON idempotency_keys (expires_unix);
```

- The database is opened with the same private-file discipline as other
  data-directory databases: `0600` for `idempotency.db` and its `-wal`/`-shm`
  sidecars, a private data directory, `secure_delete` on, and WAL mode.
- It is **not** `stats.db`, does not use the stats schema version, is not
  touched by stats retention, and is not included in a stats backup as query
  data. It is a small operational database with its own backup/restore note in
  the runbook.
- The raw request body is never stored. Only the fingerprint is.
- The idempotency path buffers at most 1 MiB of request body. A larger body on
  an allowlisted, keyed request returns `413 idempotency_body_too_large` and
  creates no row; unkeyed requests and non-allowlisted endpoints keep the API's
  normal extractor limit.
- The stored response body is capped at 1 MiB. Only allowlisted endpoints whose
  success response is a small JSON document may be added; an endpoint that can
  exceed the cap is not eligible. A response above the cap is stored as
  `completed` with `body = NULL` and a `response_too_large` marker in the safe
  headers; a replay returns the original status and safe headers with
  `409 idempotency_replay_unavailable` rather than a truncated body. This is a
  fail-closed contract violation, not a normal path.
- The store is keyed by the principal string and contains no username, email,
  IP address, cookie, bearer token, re-authentication ticket or request
  `Authorization` value.

### Lifecycle

1. **No header:** execute the handler directly. The idempotency middleware is a
   pass-through.
2. **Header present, no record:** insert a `pending` row with `created_unix`
   and `expires_unix`, then execute the handler in the same request. The insert
   is a single `INSERT` that fails on the primary key; a concurrent insert
   loses the race and follows step 6 (the existing-record path).
3. **Handler completes with a deterministic result (2xx or deterministic 4xx):**
   in one transaction, update the row to `completed` with the status, safe
   headers, capped body and `completed_unix`. Commit before writing the response
   to the client. If that commit fails, the outcome is no longer safe to retry:
   the handler may already have mutated state and a second execution could
   duplicate it. In a **separate** transaction, mark the row `unknown` with
   `unknown_unix` and, when known, the handler status, then return
   `409 idempotency_unknown`. If the `unknown` write also fails, return
   `503 idempotency_store_unavailable` and leave the row `pending`; a later read
   or the cleanup sweep promotes a stale pending row to `unknown`. No path
   deletes a pending row in order to rerun the handler.
4. **Handler returns a 5xx (or otherwise cannot prove a deterministic result):**
   mark the row `unknown` with `unknown_unix` and the 5xx status in a separate
   transaction and return the original 5xx response. The handler may have
   partially mutated state, so a retry with the same key must not execute it
   again. A 5xx that is emitted by infrastructure *before* the handler (body too
   large, auth, RBAC, rate limit) never creates a pending row in the first
   place.
5. **Record exists, state `completed`, same fingerprint:** replay the stored
   status, safe headers and body. Do not execute the handler. Add
   `Idempotency-Replayed: true` to the response.
6. **Record exists, same fingerprint, state `pending`:** if the pending lease
   has not expired, return `409 idempotency_in_progress` with `Retry-After: 1`.
   Do not execute. If the pending lease has expired (older than 60 s), promote
   the row to `unknown` in one transaction and return
   `409 idempotency_unknown`. Never delete a pending row and rerun it.
7. **Record exists, state `unknown`, same fingerprint:** return
   `409 idempotency_unknown`. Do not execute and do not replace the marker. The
   client must reconcile the resource or use a new key; the same key cannot
   safely re-execute. If the original request later completes and the row has
   not expired, it may transition `unknown` → `completed`; that is a more
   informed result, not a second execution, and subsequent retries replay it.
8. **Record exists, different fingerprint:** return
   `409 idempotency_key_reused`. Do not execute and do not replace the original
   record. The original success response remains replayable with its original
   body.
9. **Expired record:** delete it and treat the request as new. A replay after
   the TTL can execute again; this is why the TTL is documented and why clients
   should retry promptly. `unknown` rows expire on the same TTL; cleanup must
   not delete a `pending` or `unknown` row early. TTL expiry is the only path
   that permits a new execution for a previously unknown key.
10. **Store full:** delete expired rows first, then the oldest `completed` rows,
    in one transaction. Do not evict `pending` or `unknown` rows before TTL;
    evicting them would permit a rerun of an unknown outcome. If the store is
    still at `web.idempotency_max_entries`, return `503
    idempotency_store_full` with `Retry-After: 5`; do not execute. Pending rows
    older than 60 s are promoted to `unknown` first (they still count toward the
    cap until TTL), so a stuck pending row cannot be silently retried.
11. **Store unavailable:** if the database cannot be opened, written or read,
    a request **with** a key returns `503 idempotency_store_unavailable`; a
    request without a key executes normally. The server does not silently drop
    the guarantee a client explicitly asked for.

The cleanup sweep runs at startup, after a request when the store is at or
above the cap, and then every 10 minutes. It is bounded (delete at most 1 000
rows per transaction) so it cannot hold the write lock for a long time. It
promotes stale `pending` rows to `unknown`, deletes only expired rows, and
evicts only oldest `completed` rows. Expiry is enforced on read as well as by
the sweep, so a delayed sweep does not extend a key's lifetime.

## Replay semantics

### What is replayed

The replay response contains:

- the original HTTP status code;
- the body bytes stored for that entry (or the `idempotency_replay_unavailable`
  problem for the over-cap case);
- `Content-Type`, `Location` and `ETag` if the original response carried them;
- `Content-Length` derived from the stored body;
- `Idempotency-Replayed: true`.

It does not copy from the stored response:

- `Set-Cookie`, `X-Reauth-Token`, `Authorization`, `WWW-Authenticate`,
  `Proxy-Authenticate`, `X-CSRF-Token` or any other credential, session or
  re-authentication header;
- `Date`, `Server`, `X-Request-Id`, `Traceparent` or other per-attempt
  transport metadata (a replay is a new HTTP response, not a byte-for-byte
  copy of the old one; the framework may add fresh transport headers such as
  `Date`);
- a `Retry-After` from the original response unless the original was a stored
  rate-limit response; the replay carries the stored status and body, and the
  idempotency middleware never invents a new retry hint.

A replay is a normal authenticated request: authentication, RBAC and rate
limits run before the idempotency lookup. A revoked or expired credential
cannot replay a stored response. A principal that no longer has permission to
the path cannot replay a response it once received; authorization is evaluated
against the current policy, not the stored entry.

### What is not replayed

- A `5xx` response is not stored as a completed replay. The row becomes
  `unknown`, because the handler may have partially mutated state and a second
  execution could duplicate it. Retries with the same key return
  `409 idempotency_unknown`; they do not re-execute. A client that needs to
  proceed must reconcile the resource or use a new key.
- A `429` from the API rate limiter is not stored. It is a transport-level
  rejection, not the operation's result; the client should retry later, and the
  idempotency key remains usable. A `429` emitted by a handler is treated as
  `unknown`, because the handler may have run.
- A request rejected before the handler (malformed body, invalid media type,
  authentication failure, RBAC failure) never creates a completed entry. A
  validation `400`/`422` produced by the handler **is** stored, because it is a
  deterministic result of that request and replaying it is safe. A `409`
  produced by the handler is stored for the same reason; a client that wants to
  change the conflicting input must use a new key. This includes the
  configuration apply `GenerationConflict` 409: the staged write was not applied
  or persisted, the key is terminal for that outcome, and a retry with the same
  key and byte-identical body replays the stored 409 with
  `Idempotency-Replayed: true` instead of staging the write again. To retry the
  write after a generation conflict, use a new `Idempotency-Key`; the problem
  detail says so.
- Streaming responses, `101` upgrades, SSE and file downloads are not
  allowlisted.

### Headers on the original response

The original response is not modified except for `Idempotency-Replayed: false`
(optional) and the normal response headers. The middleware does not add the
key to logs, metrics labels or error details.

## Errors

All errors use the existing RFC 9457 problem-details envelope
(`application/problem+json`) and the existing `/api/v2` error normalization.
The stable short code in the table is also the Problem Details `type` suffix:
`urn:sito:api:<code>` (for example
`urn:sito:api:idempotency_key_reused`).

| Status | Code | When |
|---|---|---|
| `400` | `invalid_idempotency_key` | Empty, malformed, over-long or repeated header value. |
| `413` | `idempotency_body_too_large` | Keyed request body exceeds the 1 MiB idempotency buffer; no row is created. |
| `409` | `idempotency_key_reused` | Same scope and key, different fingerprint. |
| `409` | `idempotency_in_progress` | Same scope, key and fingerprint, first request still pending; includes `Retry-After: 1`. |
| `409` | `idempotency_unknown` | The handler ran but its outcome could not be durably completed, or it returned a 5xx; do not retry with this key. Includes the original status when known. |
| `409` | `idempotency_replay_unavailable` | Completed entry whose response body exceeded the replay cap; includes the original status in the problem detail. |
| `503` | `idempotency_store_unavailable` | Store cannot be opened, read or committed. |
| `503` | `idempotency_store_full` | Store is at its entry cap and cannot evict pending/unknown rows without risking a duplicate; includes `Retry-After: 5`. |

`425 Too Early` is **not** emitted in 2.0.0. `409` is used for both the
in-progress and reuse conflicts because it is unambiguous for an
administration API, works with existing clients and intermediaries, and does
not imply TLS early-data semantics. A future revision may add `425` only if a
client ecosystem requires it; it would be an additive alternative, not a
replacement.

A handler-generated `409` (including the configuration `GenerationConflict`)
is a completed, deterministic result. It is replayed for the same key and body
with `Idempotency-Replayed: true`; it is not re-executed. Such a conflict is
terminal for the key: the detail directs the client to use a new
`Idempotency-Key` to retry the write.

## Security

- **No credentials at rest.** The middleware strips request credentials before
  fingerprinting and never stores request headers. The response header
  allowlist excludes every cookie, session, bearer, CSRF and re-authentication
  header. A database dump cannot be used to authenticate.
- **No secrets in logs.** The key is logged only as a short hash/prefix at
  `debug`; the body is never logged; the response body is never logged. Error
  details name the code, not the stored body.
- **Body and response limits.** The idempotency path buffers at most 1 MiB of
  request body and rejects a larger keyed body with `413
  idempotency_body_too_large` before creating a row. The API's normal 2 MiB
  extractor limit still applies to unkeyed requests. The stored response body is
  capped at 1 MiB and the endpoint allowlist is limited to small JSON
  responses. A key cannot be used to make the server persist an arbitrarily
  large body.
- **Store permissions.** `0600` for the database and sidecars, private data
  directory, `secure_delete` on. A permissions repair failure disables keyed
  processing (503) rather than running with a world-readable store.
- **Principal isolation.** The primary key includes the principal. A leaked key
  from one account cannot read or block another account's response; it can only
  replay within its own account, where the caller already has the same RBAC
  scope.
- **Excluded creation flows.** Login, re-authentication, TOTP, session, API
  token and user creation are outside the first allowlist. This prevents the
  replay store from becoming a second copy of one-time tokens or session
  material and avoids replaying account-lifecycle changes before their audit
  semantics are defined.
- **No private URLs.** All `/api/v2/filtering/lists` operations are excluded
  because their response can echo the configured list `url`, which can contain
  userinfo or a private token. `POST /api/v2/upstream/test` is excluded for the
  same reason: it accepts arbitrary server URLs and echoes `server`/`error`. The
  allowlist only stores responses that are known not to contain credentials or
  private endpoint URLs.
- **No side-channel replay.** A replay runs authentication/RBAC first, and an
  entry does not bypass current authorization. A response that was valid when
  stored is not returned to a principal that has since lost access.
- **Bounded cardinality.** The store is capped by count and TTL. The key is not
  a metric label, so an attacker cannot create unbounded Prometheus series.
  Request rate limits still apply before the store lookup.

## HA behavior

- The API accepts mutations only on the master/effective master. A slave
  already rejects config writes; idempotency does not change that.
- The store is **node-local**. It is not replicated, not included in the HA
  configuration bundle and not part of `ha_state.toml`.
- A failover can lose replay state:
  - if the old master committed the mutation and the client lost the response,
    the new master has no record and a retry can execute the mutation again;
  - if the old master did not commit, the retry executes normally;
  - a request that was pending on the old master is abandoned.
- This is documented as **per-node idempotency**, not cluster-wide exactly-once.
  The cluster already has a single writable master, so two nodes do not
  concurrently execute the same key; the residual is a failover between the
  request and the retry.
- The store is not replicated because replication would need ordering,
  conflict resolution and a decision about storing response bodies on every
  node. That is disproportionate for a retry aid, and it would turn a
  node-local operational database into another replicated state machine.
- Clients that need a stronger guarantee across failover must re-read the
  resource and use conditional requests or a new key; the API docs say so.
- A promoted master starts with an empty store (or its own previous store if it
  was previously a master). It does not inherit the old master's entries. The
  old database remains on the old node for diagnosis and TTL cleanup; it is not
  copied to the new master.

## Configuration

```toml
[web]
# Kill switch. When false, Idempotency-Key is ignored on every endpoint and
# requests with a key execute normally. Default true in 2.0.0.
idempotency_enabled = true

# How long a completed or pending record remains replayable. Default 24 h.
# Range: 1..=168 hours (7 days).
idempotency_ttl_hours = 24

# Hard cap on stored records. Default 10_000. Range: 100..=100_000.
idempotency_max_entries = 10000
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `web.idempotency_enabled` | boolean | `true` | Master switch for keyed processing. `false` makes `Idempotency-Key` inert; unkeyed requests are unaffected. |
| `web.idempotency_ttl_hours` | integer | `24` | Record lifetime from creation. 1–168. A shorter TTL reduces the failover-loss window but increases duplicate risk on late retries. |
| `web.idempotency_max_entries` | integer | `10000` | Maximum rows before expiry/oldest-completed eviction. 100–100 000. |

The keys are additive `[web]` fields; there is no `config_version` bump. The
typed fields already exist in the 2.0 config foundation with exactly these
defaults and ranges, but no runtime path reads them yet; this ADR binds their
runtime semantics. They are read from the live configuration so the kill switch
takes effect for the next request. Reducing the TTL or the cap does not
immediately delete rows; the next request/cleanup enforces the new bound, and
existing rows expire on their original schedule. Increasing the cap takes
effect immediately.

An invalid value is a configuration error naming the key. A store that cannot
be opened is **not** a configuration error: the server starts, unkeyed requests
work, and keyed requests return `503 idempotency_store_unavailable` until the
store is repaired or the flag is disabled.

## OpenAPI and client contract

- Add a reusable `Idempotency-Key` header parameter to every allowlisted
  operation, marked optional, with the 8–255 `[A-Za-z0-9._:-]` rule and a UUID
  example.
- Document `400 invalid_idempotency_key`, `413 idempotency_body_too_large`,
  `409 idempotency_key_reused`, `409 idempotency_in_progress` (with
  `Retry-After`), `409 idempotency_unknown`,
  `409 idempotency_replay_unavailable`, `503 idempotency_store_unavailable` and
  `503 idempotency_store_full` for those operations. The `409` responses use the
  existing problem-details schema and add the stable `urn:sito:api:<code>`
  values above.
- Document `Idempotency-Replayed: true` on a replayed response.
- Do **not** add the parameter to excluded endpoints, including any
  `/api/v2/auth/*` user/token/credential operation.
- The public API diff and migration guide note that the header is additive and
  optional; a client that does not send it sees no behavior change.
- The OpenAPI drift test must fail if an allowlisted operation lacks the
  parameter, if an excluded credential/user/token operation gains it, if any
  `/api/v2/filtering/lists` operation gains it, or if
  `POST /api/v2/upstream/test` gains it without a redacted-body design and
  security review.

## Tests

The implementation task must add:

- **Unit:** key validation (length, character set, whitespace, repeated
  header); fingerprint canonicalization (method/path/query/body, JSON byte
  equality); scope isolation (same key, different principal/method/path);
  header allowlist on replay; no credential headers stored.
- **Integration:** first request executes and stores; identical retry replays
  status/body/safe headers without executing; different body returns
  `409 idempotency_key_reused` without overwriting; concurrent identical
  request returns `409 idempotency_in_progress` and the first completion
  becomes a replay; a keyed body over 1 MiB returns `413
  idempotency_body_too_large` and leaves no row; a pending entry older than the
  lease becomes `unknown` and is **not** rerun; TTL expiry allows a new
  execution; max-entry eviction prefers expired then oldest completed; a store
  full of pending/unknown rows returns 503 rather than evicting an unknown;
  store-unavailable returns 503 for keyed requests and leaves unkeyed requests
  working.
- **Commit failure:** fail the `completed` write after a successful handler;
  assert a durable `unknown` marker, the original request returns
  `409 idempotency_unknown` (or 503 if even the unknown write fails), a retry
  with the same key also returns `409 idempotency_unknown`, the handler is not
  called again, cleanup does not delete or evict the unknown row before TTL,
  and a new key is required to proceed. A second variant fails both writes and
  asserts the pending row is promoted to unknown on the next open/sweep, not
  rerun.
- **Handler failure:** a 5xx handler result becomes `unknown`; a retry returns
  `409 idempotency_unknown` and does not execute the handler again. A
  deterministic 4xx is stored and replayed.
- **Allowlist safety:** every `/api/v2/filtering/lists` operation and
  `POST /api/v2/upstream/test` is absent; a direct request with
  `Idempotency-Key` is passed through normally and stores no body. A
  `FilterListDto` or upstream-test response containing a URL with
  userinfo/query credentials is never persisted by any allowlisted endpoint. Add
  an explicit test that a credential-bearing upstream-test request is either
  rejected before the idempotency layer or passed through with no
  `idempotency.db` row.
- **Handler side effects:** a replay must not call the mutation handler, must
  not write an audit event for the logical mutation twice, and must not create
  a second resource. Use a counter/handler spy, not only the response body.
- **Security:** a replay cannot return `Set-Cookie`, `X-Reauth-Token`,
  `Authorization` or a CSRF header; a revoked principal cannot replay; a
  principal without RBAC cannot replay; logs and metrics contain no body and
  no full key.
- **Persistence:** restart the process and replay a completed key; corrupt or
  missing database starts the server with keyed requests failing closed; file
  modes are `0600`; WAL sidecars are private.
- **OpenAPI:** the parameter and error responses are present on exactly the
  allowlist and absent from credential/user/token operations.
- **HA:** a slave rejects a keyed mutation with the existing read-only error;
  after promotion the new master's store is empty and a retry can execute
  again (assert the documented per-node behavior, not cluster-wide replay).

## Rollout

1. Land the store, middleware, config keys and OpenAPI contract behind the
   allowlist; keep the allowlist to the table above.
2. Enable `web.idempotency_enabled = true` by default in 2.0.0. The header is
   optional, so clients that do not send it are unaffected; the kill switch is
   available before the first request.
3. Add endpoints to the allowlist only after their handler is proven
   side-effect-free on replay and their success body is bounded. Credential,
   session, token and user creation stay out until a separate review.
4. Watch `sito_api_idempotency_requests_total{result}`,
   `sito_api_idempotency_store_entries`, `..._store_bytes`,
   `..._evictions_total` and `..._errors_total` for a release. A store error
   budget is a reason to set the kill switch to `false`, not to silently ignore
   the header.
5. Do not claim cluster-wide exactly-once. The docs, API diff, migration guide
   and runbook say "per-node idempotency" and describe the failover residual.

Proposed metrics:

```text
sito_api_idempotency_requests_total{result="new"|"replay"|"in_progress"|"reused"|"unknown"|"invalid"|"store_full"|"store_unavailable"}
sito_api_idempotency_store_entries{state="pending"|"completed"|"unknown"}
sito_api_idempotency_store_bytes
sito_api_idempotency_evictions_total{reason="expired"|"cap"}
sito_api_idempotency_unknown_total{reason="completion_commit_failed"|"handler_5xx"|"pending_lease_expired"}
sito_api_idempotency_errors_total{reason}
sito_api_idempotency_replay_body_too_large_total
```

Audit/log events contain the principal id, method, path, key hash prefix,
result and status; never the body, the full key or a credential.

## Consequences

### Positive

- Clients can retry creates, updates, deletes and config applies safely for
  24 hours on the node that accepted them.
- The server can return the original response instead of forcing the client to
  guess whether the mutation landed.
- The store is separate from stats, so retention, stats schema changes and
  query-log backups cannot delete or corrupt replay records.
- Credentials and one-time tokens are structurally excluded from the store.
- The design is small: one SQLite table, one middleware, one header, additive
  config keys and optional OpenAPI parameters.

### Negative

- The store is another local database to back up, monitor and bound. It is
  small, but it is operational state.
- A failover between a mutation and its retry can duplicate the mutation; this
  is per-node idempotency, not exactly-once.
- A client that sends a semantically identical but byte-different JSON body
  gets `409 idempotency_key_reused`; the contract says retries must reuse the
  exact bytes.
- A process crash or completion-store failure while a request is pending leaves
  an `unknown` outcome. The same key returns `409 idempotency_unknown` until the
  TTL; the client must reconcile or use a new key. This is deliberately safer
  than rerunning and duplicating the mutation, but it is a real availability
  cost for that key.
- Every allowlisted endpoint needs a handler-side replay test; adding endpoints
  is a review burden, not a config change.

### Neutral / operational

- The database is `0600`; backups should include it with the other data-dir
  state but it is not query data and can be discarded on restore (losing only
  replay state).
- Disabling the flag does not delete existing rows; they expire or are cleaned
  up on the next start with the flag enabled.
- A store-full or store-error condition is visible as 503 and metrics; it is
  never hidden by executing the mutation without protection.
- The allowlist is a code constant, so enabling a new endpoint is a release,
  not an operator action.

## Alternatives considered

### Alternative 1: In-memory replay cache only

- **Pros:** No new file, no schema, no backup, very fast.
- **Cons:** Lost on every restart and failover, unbounded memory unless capped,
  and a restart is exactly when clients retry. It cannot provide the 24 h
  contract.
- **Why not chosen:** It solves only the concurrent double-click case, not the
  lost-response/restart case that motivates the feature.

### Alternative 2: Table in `stats.db` (schema v2)

- **Pros:** Reuses the existing SQLite connection, backup and migration
  machinery; no new file.
- **Cons:** Couples API correctness to stats retention, rollup cleanup and the
  stats schema; a stats migration or a retention/VACUUM operation can block or
  corrupt the API path; response bodies would live next to query data; the
  stats DB is large and not a natural home for operational API state.
- **Why not chosen:** The failure domains and backup/retention policies are
  different. A separate small database is simpler to reason about and to
  discard/restore independently.

### Alternative 3: Request-ID only

- **Pros:** No storage; the client sends a unique ID and the server logs it.
- **Cons:** A request ID identifies an attempt, not a logical operation. The
  server has no record of whether the first attempt completed, so it cannot
  replay or reject a duplicate. Correlating logs after the fact is not
  idempotency.
- **Why not chosen:** It does not change the mutation's outcome.

### Alternative 4: Replicate the store across HA nodes

- **Pros:** A retry after failover could replay the original response.
- **Cons:** Requires ordering/consensus, conflict handling, a decision about
  storing response bodies on every node, and a new replicated state machine.
  The API is master-only, so the only window is failover; the cost is
  disproportionate and the security surface grows.
- **Why not chosen:** Per-node idempotency is a documented, bounded residual
  and matches the existing master-only API model. A future cluster-wide
  guarantee needs its own ADR.

### Alternative 5: Require `If-Match`/resource versions only

- **Pros:** Uses standard HTTP concurrency and no server store.
- **Cons:** Does not cover creates, deletes, refreshes or config applies; a
  client still cannot recover the original success response; resource versions
  do not exist for every endpoint.
- **Why not chosen:** It is complementary, not a replacement. Clients may use
  conditional requests in addition to an idempotency key.

## References

- [ADR-0002: High Availability Architecture (Master/Slave Push Replication)](0002-ha-master-slave-push.md)
- [ADR-0010: Opt-In HA Automatic Promotion with a Lease Witness](0010-ha-automatic-promotion.md)
- [Configuration reference §11 `[web]`/`[auth]`](../configuration-reference.md#11-web--auth--administration-api-and-web-interface)
- [API errors](../2.0-api-errors.md)
- [User management and re-authentication](../user-management.md)
- [2.0 public API diff](../2.0-public-api-diff.md)
