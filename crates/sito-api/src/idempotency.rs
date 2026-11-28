//! `Idempotency-Key` support for allowlisted mutating `/api/v2` endpoints.
//!
//! The replay store lives in its own SQLite database (`idempotency.db`) under
//! the server data directory. It is deliberately separate from `stats.db`:
//! replay records are API state, not query data, and must not be affected by
//! statistics retention or the stats schema. Request bodies are never stored;
//! only a BLAKE3 fingerprint and a capped, header-filtered response body are.

use crate::auth::rbac::{AuthUser, authenticate_request, charge_api_rate_limit};
use crate::auth::token::Role;
use crate::error::ProblemDetails;
use crate::state::ServerContext;
use axum::body::{Body, to_bytes};
use axum::extract::{OriginalUri, Request, State};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use utoipa::Modify;

/// Request header carrying the client-generated operation key.
pub const IDEMPOTENCY_KEY_HEADER: &str = "Idempotency-Key";
/// Response header marking a response served from the replay store.
pub const REPLAYED_HEADER: &str = "Idempotency-Replayed";

/// Maximum request body buffered for a keyed allowlisted request.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Maximum response body captured for replay. The allowlist only contains
/// small JSON responses; an over-cap response is stored as unknown rather than
/// truncated.
const MAX_RESPONSE_CAPTURE: usize = 8 * 1024 * 1024;
/// A pending row older than this is treated as an abandoned/unknown result.
const PENDING_UNKNOWN_SECS: i64 = 60;

const STATE_PENDING: &str = "pending";
const STATE_COMPLETED: &str = "completed";
const STATE_UNKNOWN: &str = "unknown";

const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS idempotency_keys (
    principal       TEXT    NOT NULL,
    method          TEXT    NOT NULL,
    path            TEXT    NOT NULL,
    idem_key        TEXT    NOT NULL,
    fingerprint     TEXT    NOT NULL,
    state           TEXT    NOT NULL,
    status          INTEGER,
    headers_json    TEXT,
    body            BLOB,
    created_unix    INTEGER NOT NULL,
    completed_unix  INTEGER,
    expires_unix    INTEGER NOT NULL,
    PRIMARY KEY (principal, method, path, idem_key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idempotency_keys_expiry
    ON idempotency_keys (expires_unix);
";

/// One allowlisted operation: method, OpenAPI/router path template and the
/// minimum role the handler requires.
#[derive(Debug, Clone, Copy)]
pub struct AllowlistEntry {
    /// Uppercase HTTP method.
    pub method: &'static str,
    /// Router/OpenAPI path template.
    pub template: &'static str,
    /// Minimum role enforced by the handler.
    pub role: Role,
}

/// First-version allowlist: non-secret mutating routes only.
///
/// Filter-list create/update/delete are deliberately excluded even though
/// their response is JSON: `FilterListDto.url` can embed credentials or
/// tokens, and the replayed response body is stored on disk. `upstream/test`
/// is excluded because it echoes arbitrary server strings and errors, which
/// can also contain a credential-bearing URL. Token/user creation and all
/// authentication flows stay excluded as well.
pub const ALLOWLIST: &[AllowlistEntry] = &[
    AllowlistEntry {
        method: "PUT",
        template: "/api/v2/config",
        role: Role::Admin,
    },
    AllowlistEntry {
        method: "POST",
        template: "/api/v2/rewrites",
        role: Role::Operator,
    },
    AllowlistEntry {
        method: "PUT",
        template: "/api/v2/rewrites/{id}",
        role: Role::Operator,
    },
    AllowlistEntry {
        method: "DELETE",
        template: "/api/v2/rewrites/{id}",
        role: Role::Operator,
    },
    AllowlistEntry {
        method: "POST",
        template: "/api/v2/clients/groups",
        role: Role::Operator,
    },
    AllowlistEntry {
        method: "PUT",
        template: "/api/v2/clients/groups/{name}",
        role: Role::Operator,
    },
];

/// Returns the allowlist entry for a concrete request, if any.
#[must_use]
pub fn allowlist_entry(method: &Method, path: &str) -> Option<&'static AllowlistEntry> {
    ALLOWLIST
        .iter()
        .find(|entry| entry.method == method.as_str() && path_matches(entry.template, path))
}

/// Matches a concrete path against a router-style template with `{name}`
/// captures. Captures may not be empty and cannot span a `/`.
fn path_matches(template: &str, path: &str) -> bool {
    let template: Vec<&str> = template.split('/').collect();
    let path: Vec<&str> = path.split('/').collect();
    template.len() == path.len()
        && template.iter().zip(&path).all(|(expected, actual)| {
            if expected.starts_with('{') && expected.ends_with('}') {
                !actual.is_empty()
            } else {
                expected == actual
            }
        })
}

/// Stable principal identifier used in the store key.
///
/// Sessions and account-owned API tokens share one scope (the account), while
/// a legacy ownerless token is scoped to the token id. The username is hashed
/// so no username is written to `idempotency.db`.
fn principal_for(user: &AuthUser) -> String {
    if let Some(owner) = user.owner.as_deref() {
        return format!("user:{}", hash_identifier("user", owner));
    }
    if let Some(token_id) = user.token_id.as_deref() {
        return format!("token:{token_id}");
    }
    format!("user:{}", hash_identifier("user", &user.username))
}

fn hash_identifier(kind: &str, value: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"sito-idempotency-principal\n");
    hasher.update(kind.as_bytes());
    hasher.update(b"\n");
    hasher.update(value.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// BLAKE3 fingerprint of the request identity, excluding credentials.
fn request_fingerprint(method: &Method, path: &str, query: &str, body: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(method.as_str().as_bytes());
    hasher.update(b"\n");
    hasher.update(path.as_bytes());
    hasher.update(b"\n");
    hasher.update(canonical_query(query).as_bytes());
    hasher.update(b"\n");
    hasher.update(body);
    hasher.finalize().to_hex().to_string()
}

/// Sorts query parameters by name then value. Allowlisted endpoints do not use
/// query parameters, but canonicalizing keeps the fingerprint stable if one is
/// added later.
fn canonical_query(query: &str) -> String {
    let mut parts: Vec<&str> = query.split('&').filter(|part| !part.is_empty()).collect();
    parts.sort_unstable();
    parts.join("&")
}

/// Extracts and validates the optional key header.
///
/// Returns `Ok(None)` when absent, `Err(())` for a malformed/repeated value.
fn idempotency_key(headers: &axum::http::HeaderMap) -> Result<Option<String>, ()> {
    let mut values = headers.get_all(IDEMPOTENCY_KEY_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let Ok(value) = value.to_str() else {
        return Err(());
    };
    let value = value.trim();
    if !(8..=255).contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
    {
        return Err(());
    }
    Ok(Some(value.to_string()))
}

/// Lookup scope for one keyed operation.
#[derive(Debug, Clone)]
struct Scope {
    principal: String,
    method: String,
    path: String,
    key: String,
}

impl Scope {
    fn new(user: &AuthUser, method: &Method, path: &str, key: &str) -> Self {
        Self {
            principal: principal_for(user),
            method: method.as_str().to_string(),
            path: path.to_string(),
            key: key.to_string(),
        }
    }
}

/// Response header subset that is safe to persist and replay.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredHeaders {
    #[serde(default)]
    values: Vec<(String, String)>,
    /// The original body exceeded the replay cap; a replay is unavailable.
    #[serde(default)]
    response_too_large: bool,
}

/// A completed response ready for replay.
#[derive(Debug, Clone)]
struct StoredResponse {
    status: u16,
    headers: StoredHeaders,
    body: Option<Vec<u8>>,
}

/// Outcome of the transactional insert/check.
#[derive(Debug)]
enum BeginOutcome {
    New,
    Replay(StoredResponse),
    InProgress,
    Reused,
    Unknown,
    StoreFull,
}

/// Errors returned by the replay store. Every variant is surfaced to keyed
/// clients as `503 idempotency_store_unavailable`; unkeyed requests continue.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("idempotency store I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("idempotency store SQL error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("idempotency store is unavailable")]
    Unavailable,
    #[error("idempotency record disappeared before completion")]
    MissingRecord,
    #[error("injected test failure")]
    Injected,
}

/// Node-local SQLite replay store.
#[derive(Clone)]
pub struct IdempotencyStore {
    inner: Option<Arc<StoreInner>>,
}

struct StoreInner {
    pool: SqlitePool,
    path: PathBuf,
    /// In-process serialization of check/insert/complete/cleanup. Cross-process
    /// safety still relies on the SQLite primary key and busy timeout.
    lock: Mutex<()>,
    #[cfg(test)]
    fail_complete: AtomicBool,
}

impl IdempotencyStore {
    /// Opens (or creates) the store at `path` with mode `0600`, WAL and
    /// `secure_delete`.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        let directory = path
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        tokio::fs::create_dir_all(&directory).await?;
        ensure_private_file(&path)?;

        let options = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5))
            .pragma("secure_delete", "ON");
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await?;

        sqlx::raw_sql(SCHEMA).execute(&pool).await?;
        repair_permissions(&path)?;

        Ok(Self {
            inner: Some(Arc::new(StoreInner {
                pool,
                path,
                lock: Mutex::new(()),
                #[cfg(test)]
                fail_complete: AtomicBool::new(false),
            })),
        })
    }

    /// A store that is not backed by a database. Used by test contexts that do
    /// not exercise idempotency; keyed allowlisted requests fail closed with
    /// `503`.
    #[must_use]
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    fn inner(&self) -> Result<&Arc<StoreInner>, StoreError> {
        self.inner.as_ref().ok_or(StoreError::Unavailable)
    }

    /// Deletes expired rows and evicts the oldest completed rows over the cap.
    pub async fn cleanup(&self, max_entries: usize) -> Result<(), StoreError> {
        let inner = self.inner()?;
        let _guard = inner.lock.lock().await;
        let mut tx = inner.pool.begin().await?;
        delete_expired(&mut tx, now_unix()).await?;
        evict_completed_over_cap(&mut tx, max_entries).await?;
        tx.commit().await?;
        repair_permissions(&inner.path)?;
        Ok(())
    }

    /// Transactionally checks for an existing record and inserts `pending` for
    /// a new operation.
    async fn begin(
        &self,
        scope: &Scope,
        fingerprint: &str,
        ttl_secs: i64,
        max_entries: usize,
    ) -> Result<BeginOutcome, StoreError> {
        let inner = self.inner()?;
        let _guard = inner.lock.lock().await;
        let now = now_unix();
        let expires = now.saturating_add(ttl_secs);
        let mut tx = inner.pool.begin().await?;

        // Expiry is enforced on read as well as by the bounded sweep.
        delete_expired(&mut tx, now).await?;

        if let Some(row) = fetch_record(&mut tx, scope).await? {
            let existing: String = row.get("fingerprint");
            let state: String = row.get("state");
            let existing_expires: i64 = row.get("expires_unix");
            if existing_expires <= now {
                delete_record(&mut tx, scope).await?;
            } else if existing != fingerprint {
                tx.commit().await?;
                return Ok(BeginOutcome::Reused);
            } else {
                match state.as_str() {
                    STATE_COMPLETED => {
                        let response = decode_response(&row);
                        tx.commit().await?;
                        return Ok(BeginOutcome::Replay(response));
                    }
                    STATE_UNKNOWN => {
                        tx.commit().await?;
                        return Ok(BeginOutcome::Unknown);
                    }
                    STATE_PENDING => {
                        let created: i64 = row.get("created_unix");
                        if now.saturating_sub(created) >= PENDING_UNKNOWN_SECS {
                            // The handler outcome is unknown. Keep a durable
                            // marker so a retry cannot re-run the mutation.
                            set_unknown(&mut tx, scope).await?;
                            tx.commit().await?;
                            return Ok(BeginOutcome::Unknown);
                        }
                        tx.commit().await?;
                        return Ok(BeginOutcome::InProgress);
                    }
                    _ => {
                        // An unrecognized state is treated as unknown rather
                        // than silently re-running the handler.
                        set_unknown(&mut tx, scope).await?;
                        tx.commit().await?;
                        return Ok(BeginOutcome::Unknown);
                    }
                }
            }
        }

        evict_completed_over_cap(&mut tx, max_entries).await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM idempotency_keys")
            .fetch_one(&mut *tx)
            .await?;
        if usize::try_from(count).unwrap_or(usize::MAX) >= max_entries {
            tx.commit().await?;
            return Ok(BeginOutcome::StoreFull);
        }

        sqlx::query(
            "INSERT INTO idempotency_keys
             (principal, method, path, idem_key, fingerprint, state, created_unix, expires_unix)
             VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)",
        )
        .bind(&scope.principal)
        .bind(&scope.method)
        .bind(&scope.path)
        .bind(&scope.key)
        .bind(fingerprint)
        .bind(now)
        .bind(expires)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(BeginOutcome::New)
    }

    /// Marks a successful handler result as completed.
    async fn complete(
        &self,
        scope: &Scope,
        status: u16,
        headers: &StoredHeaders,
        body: &[u8],
    ) -> Result<(), StoreError> {
        let inner = self.inner()?;
        let _guard = inner.lock.lock().await;
        #[cfg(test)]
        if inner.fail_complete.swap(false, Ordering::SeqCst) {
            return Err(StoreError::Injected);
        }
        let headers_json = serde_json::to_string(headers).map_err(|_| StoreError::Unavailable)?;
        let body = if headers.response_too_large {
            None
        } else {
            Some(body.to_vec())
        };
        let result = sqlx::query(
            "UPDATE idempotency_keys
             SET state = 'completed', status = ?, headers_json = ?, body = ?,
                 completed_unix = ?
             WHERE principal = ? AND method = ? AND path = ? AND idem_key = ?
               AND state = 'pending'",
        )
        .bind(i64::from(status))
        .bind(headers_json)
        .bind(body)
        .bind(now_unix())
        .bind(&scope.principal)
        .bind(&scope.method)
        .bind(&scope.path)
        .bind(&scope.key)
        .execute(&inner.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::MissingRecord);
        }
        repair_permissions(&inner.path)?;
        Ok(())
    }

    /// Durably records that a mutation ran but its response could not be
    /// stored. Retries return `409 idempotency_unknown` instead of re-running.
    async fn mark_unknown(
        &self,
        scope: &Scope,
        fingerprint: &str,
        ttl_secs: i64,
    ) -> Result<(), StoreError> {
        let inner = self.inner()?;
        let _guard = inner.lock.lock().await;
        let now = now_unix();
        sqlx::query(
            "INSERT INTO idempotency_keys
             (principal, method, path, idem_key, fingerprint, state, created_unix, expires_unix)
             VALUES (?, ?, ?, ?, ?, 'unknown', ?, ?)
             ON CONFLICT(principal, method, path, idem_key) DO UPDATE SET
                 state = 'unknown',
                 status = NULL,
                 headers_json = NULL,
                 body = NULL,
                 completed_unix = NULL,
                 expires_unix = MAX(idempotency_keys.expires_unix, excluded.expires_unix)
             WHERE idempotency_keys.state <> 'completed'",
        )
        .bind(&scope.principal)
        .bind(&scope.method)
        .bind(&scope.path)
        .bind(&scope.key)
        .bind(fingerprint)
        .bind(now)
        .bind(now.saturating_add(ttl_secs.max(1)))
        .execute(&inner.pool)
        .await?;
        repair_permissions(&inner.path).ok();
        Ok(())
    }

    /// Removes the pending marker after a handler failure that must remain
    /// retryable (`5xx`/`429`).
    async fn abandon(&self, scope: &Scope) -> Result<(), StoreError> {
        let inner = self.inner()?;
        let _guard = inner.lock.lock().await;
        sqlx::query(
            "DELETE FROM idempotency_keys
             WHERE principal = ? AND method = ? AND path = ? AND idem_key = ?
               AND state = 'pending'",
        )
        .bind(&scope.principal)
        .bind(&scope.method)
        .bind(&scope.path)
        .bind(&scope.key)
        .execute(&inner.pool)
        .await?;
        Ok(())
    }

    #[cfg(test)]
    fn fail_next_complete(&self) {
        if let Some(inner) = &self.inner {
            inner.fail_complete.store(true, Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    async fn count(&self) -> i64 {
        let pool = &self.inner.as_ref().expect("store").pool;
        sqlx::query_scalar("SELECT COUNT(*) FROM idempotency_keys")
            .fetch_one(pool)
            .await
            .expect("count")
    }
}

async fn fetch_record(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    scope: &Scope,
) -> Result<Option<sqlx::sqlite::SqliteRow>, sqlx::Error> {
    sqlx::query(
        "SELECT fingerprint, state, status, headers_json, body, created_unix, expires_unix
         FROM idempotency_keys
         WHERE principal = ? AND method = ? AND path = ? AND idem_key = ?",
    )
    .bind(&scope.principal)
    .bind(&scope.method)
    .bind(&scope.path)
    .bind(&scope.key)
    .fetch_optional(&mut **tx)
    .await
}

async fn delete_record(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    scope: &Scope,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM idempotency_keys
         WHERE principal = ? AND method = ? AND path = ? AND idem_key = ?",
    )
    .bind(&scope.principal)
    .bind(&scope.method)
    .bind(&scope.path)
    .bind(&scope.key)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn set_unknown(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    scope: &Scope,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE idempotency_keys
         SET state = 'unknown', status = NULL, headers_json = NULL, body = NULL,
             completed_unix = NULL
         WHERE principal = ? AND method = ? AND path = ? AND idem_key = ?",
    )
    .bind(&scope.principal)
    .bind(&scope.method)
    .bind(&scope.path)
    .bind(&scope.key)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn delete_expired(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    now: i64,
) -> Result<u64, sqlx::Error> {
    let result = sqlx::query("DELETE FROM idempotency_keys WHERE expires_unix <= ?")
        .bind(now)
        .execute(&mut **tx)
        .await?;
    Ok(result.rows_affected())
}

/// Evicts oldest completed rows (never `pending` or `unknown`) to make room at
/// the cap.
async fn evict_completed_over_cap(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    max_entries: usize,
) -> Result<u64, sqlx::Error> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM idempotency_keys")
        .fetch_one(&mut **tx)
        .await?;
    let max = i64::try_from(max_entries).unwrap_or(i64::MAX);
    if count < max {
        return Ok(0);
    }
    let excess = count.saturating_sub(max).saturating_add(1);
    let rows = sqlx::query(
        "SELECT principal, method, path, idem_key FROM idempotency_keys
         WHERE state = 'completed'
         ORDER BY created_unix ASC
         LIMIT ?",
    )
    .bind(excess)
    .fetch_all(&mut **tx)
    .await?;
    let mut removed = 0;
    for row in rows {
        let result = sqlx::query(
            "DELETE FROM idempotency_keys
             WHERE principal = ? AND method = ? AND path = ? AND idem_key = ?",
        )
        .bind(row.get::<String, _>("principal"))
        .bind(row.get::<String, _>("method"))
        .bind(row.get::<String, _>("path"))
        .bind(row.get::<String, _>("idem_key"))
        .execute(&mut **tx)
        .await?;
        removed += result.rows_affected();
    }
    Ok(removed)
}

fn decode_response(row: &sqlx::sqlite::SqliteRow) -> StoredResponse {
    let headers_json: Option<String> = row.get("headers_json");
    let headers = headers_json
        .as_deref()
        .and_then(|value| serde_json::from_str::<StoredHeaders>(value).ok())
        .unwrap_or_default();
    let body: Option<Vec<u8>> = row.get("body");
    let status = row
        .get::<Option<i64>, _>("status")
        .and_then(|value| u16::try_from(value).ok())
        .unwrap_or(500);
    StoredResponse {
        status,
        headers: StoredHeaders {
            response_too_large: headers.response_too_large || body.is_none(),
            values: headers.values,
        },
        body,
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

fn safe_response_headers(headers: &axum::http::HeaderMap, too_large: bool) -> StoredHeaders {
    let mut values = Vec::new();
    for name in [header::CONTENT_TYPE, header::LOCATION, header::ETAG] {
        if let Some(value) = headers.get(&name)
            && let Ok(value) = value.to_str()
        {
            values.push((name.as_str().to_string(), value.to_string()));
        }
    }
    StoredHeaders {
        values,
        response_too_large: too_large,
    }
}

fn idempotency_problem(
    status: StatusCode,
    code: &str,
    detail: impl Into<String>,
) -> ProblemDetails {
    let mut problem = ProblemDetails::new(status, "Idempotency Conflict", detail);
    problem.error_type = format!("urn:sito:api:{code}");
    problem
}

fn error_response(problem: ProblemDetails) -> Response {
    problem.into_response()
}

/// Axum middleware implementing the keyed request lifecycle.
///
/// Ordering: the global CSRF and HA read-only layers run first, then this
/// middleware authenticates the caller, charges the account API rate limit and
/// enforces the handler's role before touching the store. A replayed response
/// therefore never bypasses current authentication, authorization or rate
/// limiting.
pub async fn idempotency_middleware(
    State(ctx): State<ServerContext>,
    request: Request,
    next: Next,
) -> Response {
    let config = ctx.config.load();
    let web = config.get_web_config();
    drop(config);
    if !web.idempotency_enabled {
        return next.run(request).await;
    }

    let method = request.method().clone();
    // `Router::nest` rewrites the inner `Uri` to the suffix (`/rewrites`);
    // `OriginalUri` keeps the client-visible `/api/v2/...` path used for the
    // allowlist and the store scope.
    let path = request
        .extensions()
        .get::<OriginalUri>()
        .map_or_else(|| request.uri().path(), |uri| uri.0.path())
        .to_string();
    let Some(entry) = allowlist_entry(&method, &path) else {
        return next.run(request).await;
    };
    if request.headers().get(IDEMPOTENCY_KEY_HEADER).is_none() {
        return next.run(request).await;
    }

    let (mut parts, body) = request.into_parts();
    let Ok(user) = authenticate_request(&parts, &ctx.auth_mgr) else {
        // Preserve the normal handler/extractor 401 path.
        return next.run(Request::from_parts(parts, body)).await;
    };
    if user.role < entry.role {
        return error_response(ProblemDetails::forbidden(format!(
            "Insufficient privileges: requires at least {} role",
            entry.role.as_str()
        )));
    }
    if let Err(problem) = charge_api_rate_limit(&mut parts, &ctx.auth_mgr, &user) {
        return error_response(problem);
    }

    let key = match idempotency_key(&parts.headers) {
        Ok(Some(key)) => key,
        Ok(None) => return next.run(Request::from_parts(parts, body)).await,
        Err(()) => {
            return error_response(idempotency_problem(
                StatusCode::BAD_REQUEST,
                "invalid_idempotency_key",
                "Idempotency-Key must be a single value of 8-255 characters from [A-Za-z0-9._:-].",
            ));
        }
    };

    let bytes = match to_bytes(body, MAX_BODY_BYTES.saturating_add(1)).await {
        Ok(bytes) if bytes.len() <= MAX_BODY_BYTES => bytes,
        _ => {
            return error_response(idempotency_problem(
                StatusCode::PAYLOAD_TOO_LARGE,
                "idempotency_body_too_large",
                "A keyed idempotent request body must not exceed 1 MiB.",
            ));
        }
    };
    let query = parts.uri.query().unwrap_or_default().to_string();
    let fingerprint = request_fingerprint(&method, &path, &query, &bytes);
    let scope = Scope::new(&user, &method, &path, &key);
    let ttl_secs = i64::from(web.idempotency_ttl_hours).saturating_mul(3600);

    let outcome = ctx
        .idempotency
        .begin(&scope, &fingerprint, ttl_secs, web.idempotency_max_entries)
        .await;
    match outcome {
        Ok(BeginOutcome::New) => {
            let response = next
                .run(Request::from_parts(parts, Body::from(bytes)))
                .await;
            finish_new(&ctx, &scope, &fingerprint, response, ttl_secs).await
        }
        Ok(BeginOutcome::Replay(stored)) => replay_response(stored),
        Ok(BeginOutcome::InProgress) => {
            let mut problem = idempotency_problem(
                StatusCode::CONFLICT,
                "idempotency_in_progress",
                "A request with this Idempotency-Key is still in progress. Retry shortly with the same key.",
            );
            problem.retry_after_secs = Some(1);
            error_response(problem)
        }
        Ok(BeginOutcome::Reused) => error_response(idempotency_problem(
            StatusCode::CONFLICT,
            "idempotency_key_reused",
            "This Idempotency-Key was already used with a different request body. Use a new key for a different operation.",
        )),
        Ok(BeginOutcome::Unknown) => error_response(idempotency_problem(
            StatusCode::CONFLICT,
            "idempotency_unknown",
            "The outcome of the original request is unknown because its response could not be stored. The request is not re-executed; re-read the resource before retrying with a new key.",
        )),
        Ok(BeginOutcome::StoreFull) => {
            let mut problem = idempotency_problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "idempotency_store_full",
                "The idempotency replay store is full. Retry later or disable keyed processing.",
            );
            problem.retry_after_secs = Some(5);
            error_response(problem)
        }
        Err(error) => {
            tracing::warn!(error = %error, "Idempotency store begin failed");
            error_response(idempotency_problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "idempotency_store_unavailable",
                "The idempotency replay store is unavailable. Retry later or omit Idempotency-Key.",
            ))
        }
    }
}

/// Captures the handler response, stores a completed or unknown marker, and
/// returns the (possibly rebuilt) response.
async fn finish_new(
    ctx: &ServerContext,
    scope: &Scope,
    fingerprint: &str,
    response: Response,
    ttl_secs: i64,
) -> Response {
    let (parts, body) = response.into_parts();
    let status = parts.status;
    let captured = to_bytes(body, MAX_RESPONSE_CAPTURE).await;
    let (bytes, capture_failed) = match captured {
        Ok(bytes) => {
            let too_large = bytes.len() > MAX_BODY_BYTES;
            (bytes, too_large)
        }
        Err(_) => (axum::body::Bytes::new(), true),
    };

    // Transport-level failures stay retryable and are not replay results.
    if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
        if let Err(error) = ctx.idempotency.abandon(scope).await {
            tracing::warn!(error = %error, "Idempotency abandon failed");
        }
        return Response::from_parts(parts, Body::from(bytes));
    }

    let headers = safe_response_headers(
        &parts.headers,
        capture_failed || bytes.len() > MAX_BODY_BYTES,
    );
    let stored = if capture_failed {
        Err(StoreError::Injected)
    } else {
        ctx.idempotency
            .complete(scope, status.as_u16(), &headers, &bytes)
            .await
    };
    if let Err(error) = stored {
        // The handler already ran. Persist a durable unknown marker so a retry
        // cannot re-execute the mutation; if even that fails, the pending row
        // is never reclaimed automatically (only transitioned to unknown).
        if let Err(marker_error) = ctx
            .idempotency
            .mark_unknown(scope, fingerprint, ttl_secs)
            .await
        {
            tracing::warn!(error = %marker_error, "Idempotency unknown marker failed");
        }
        tracing::warn!(error = %error, "Idempotency completion failed");
        return error_response(idempotency_problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "idempotency_store_unavailable",
            "The request was executed but its idempotent response could not be stored. Re-read the resource before retrying.",
        ));
    }

    Response::from_parts(parts, Body::from(bytes))
}

fn replay_response(stored: StoredResponse) -> Response {
    if stored.headers.response_too_large || stored.body.is_none() {
        return error_response(idempotency_problem(
            StatusCode::CONFLICT,
            "idempotency_replay_unavailable",
            format!(
                "The original response (status {}) exceeded the idempotency replay body cap and cannot be replayed.",
                stored.status
            ),
        ));
    }
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(stored.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
    for (name, value) in &stored.headers.values {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            builder = builder.header(name, value);
        }
    }
    builder
        .header(REPLAYED_HEADER, "true")
        .body(Body::from(stored.body.unwrap_or_default()))
        .unwrap_or_else(|_| {
            error_response(idempotency_problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "idempotency_store_unavailable",
                "The stored idempotent response could not be reconstructed.",
            ))
        })
}

/// OpenAPI modifier adding the header parameter, stable error responses and
/// replay header to exactly the allowlisted operations.
pub struct IdempotencyOpenApi;

impl Modify for IdempotencyOpenApi {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let Ok(mut document) = serde_json::to_value(&*openapi) else {
            return;
        };
        for entry in ALLOWLIST {
            let method = entry.method.to_ascii_lowercase();
            let Some(operation) = document
                .get_mut("paths")
                .and_then(|paths| paths.get_mut(entry.template))
                .and_then(|item| item.get_mut(&method))
            else {
                continue;
            };
            add_header_parameter(operation);
            add_error_responses(operation);
            add_replay_header(operation);
            append_description(operation);
        }
        if let Ok(updated) = serde_json::from_value(document) {
            *openapi = updated;
        }
    }
}

fn add_header_parameter(operation: &mut Value) {
    let parameters = operation
        .as_object_mut()
        .expect("operation")
        .entry("parameters")
        .or_insert_with(|| Value::Array(Vec::new()));
    let Some(parameters) = parameters.as_array_mut() else {
        return;
    };
    let exists = parameters.iter().any(|parameter| {
        parameter["in"] == "header"
            && parameter["name"]
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(IDEMPOTENCY_KEY_HEADER))
    });
    if exists {
        return;
    }
    parameters.push(json!({
        "name": IDEMPOTENCY_KEY_HEADER,
        "in": "header",
        "required": false,
        "description": "Optional client-generated key for safe retries. Scope is (principal, method, path, key); the request fingerprint is method + path + canonical query + raw body. Same key and same body replays the original response; a different body returns 409. Value: 8-255 characters from [A-Za-z0-9._:-].",
        "schema": {
            "type": "string",
            "minLength": 8,
            "maxLength": 255,
            "pattern": "^[A-Za-z0-9._:-]+$",
            "example": "3f1c0a0e-8f0d-4a4c-9f7f-2f6a1d0b9c11"
        }
    }));
}

fn add_error_responses(operation: &mut Value) {
    let Some(responses) = operation
        .get_mut("responses")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    responses.entry("400").or_insert_with(|| {
        problem_json(
            "Invalid Idempotency-Key (empty, malformed, repeated or over-long).",
            None,
        )
    });
    responses.entry("413").or_insert_with(|| {
        problem_json(
            "A keyed idempotent request body exceeds the 1 MiB buffer; no record is created.",
            None,
        )
    });
    if let Some(existing) = responses.get_mut("409") {
        let description = existing
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(description) = description
            && !description.contains("Idempotency-Key")
        {
            existing["description"] = Value::String(format!(
                "{description} With Idempotency-Key: reused key/different body (urn:sito:api:idempotency_key_reused), in progress (urn:sito:api:idempotency_in_progress), unknown outcome (urn:sito:api:idempotency_unknown), or an over-cap replay (urn:sito:api:idempotency_replay_unavailable)."
            ));
        }
    } else {
        responses.insert(
            "409".to_string(),
            problem_json(
                "Idempotency-Key conflict: reused with a different body, request still in progress, unknown original outcome, or replay body unavailable.",
                Some(("Retry-After", "1 second for idempotency_in_progress")),
            ),
        );
    }
    responses.entry("503").or_insert_with(|| {
        problem_json(
            "The idempotency replay store is unavailable or full; the mutation was not re-executed.",
            Some(("Retry-After", "5 seconds for idempotency_store_full")),
        )
    });
}

fn problem_json(description: &str, retry: Option<(&str, &str)>) -> Value {
    let mut response = json!({
        "description": description,
        "content": {
            "application/problem+json": {
                "schema": { "$ref": "#/components/schemas/ProblemDetails" }
            }
        }
    });
    if let Some((header, description)) = retry {
        response["headers"] = json!({
            header: {
                "description": description,
                "schema": { "type": "integer" }
            }
        });
    }
    response
}

fn add_replay_header(operation: &mut Value) {
    let Some(responses) = operation
        .get_mut("responses")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    for (status, response) in responses {
        if !status.starts_with('2') || !response.is_object() {
            continue;
        }
        let headers = response
            .as_object_mut()
            .expect("response")
            .entry("headers")
            .or_insert_with(|| json!({}));
        if let Some(headers) = headers.as_object_mut() {
            headers.entry(REPLAYED_HEADER).or_insert_with(|| {
                json!({
                    "description": "true when this response was replayed from the idempotency store.",
                    "schema": { "type": "string", "enum": ["true"] }
                })
            });
        }
    }
}

fn append_description(operation: &mut Value) {
    let Some(object) = operation.as_object_mut() else {
        return;
    };
    let note = "Supports the optional Idempotency-Key header (per-node replay; see ADR-0012).";
    match object
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_string)
    {
        Some(description) if description.contains("Idempotency-Key") => {}
        Some(description) => {
            object.insert(
                "description".to_string(),
                Value::String(format!("{description} {note}")),
            );
        }
        None => {
            object.insert("description".to_string(), Value::String(note.to_string()));
        }
    }
}

#[cfg(unix)]
fn set_private_permissions(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(_) => {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(not(unix))]
fn set_private_permissions(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

/// Creates the database file with mode `0600` and repairs an existing file.
/// Symlinks are refused so a hostile data directory cannot redirect writes.
fn ensure_private_file(path: &Path) -> Result<(), StoreError> {
    if let Ok(metadata) = std::fs::symlink_metadata(path)
        && metadata.file_type().is_symlink()
    {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to use symlinked idempotency store '{}'",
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
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                set_private_permissions(path)
            }
            Err(error) => Err(error.into()),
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
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

/// Repairs `0600` on the database and its WAL/SHM sidecars.
fn repair_permissions(path: &Path) -> Result<(), StoreError> {
    set_private_permissions(path)?;
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        set_private_permissions(Path::new(&sidecar))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
