use super::*;
use crate::auth::token::Role;
use crate::openapi::ApiDoc;
use axum::Router;
use axum::body::to_bytes;
use axum::http::{HeaderMap, Request, header};
use axum::routing::post;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Notify;
use tower::ServiceExt;
use utoipa::OpenApi;

const REWRITE_BODY: &str = r#"{"domain":"printer.lan","record_type":"A","answer":"10.0.0.1"}"#;
const CONFIG_V2_BASE: &str = "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n";
const CONFIG_V2_CHANGED: &str = "config_version = 2\n[upstream]\nservers = [\"9.9.9.9\"]\n";

async fn token(ctx: &ServerContext, role: Role) -> String {
    ctx.auth_mgr
        .create_token("idempotency-test", role, None)
        .await
        .expect("create token")
        .1
        .token
}

fn keyed_request(
    method: Method,
    path: &str,
    token: Option<&str>,
    key: Option<&str>,
    body: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(key) = key {
        builder = builder.header(IDEMPOTENCY_KEY_HEADER, key);
    }
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    builder
        .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
        .expect("request")
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    key: Option<&str>,
    body: Option<&str>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let request = keyed_request(method, path, token, key, body);
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body")
        .to_vec();
    (status, headers, bytes)
}

fn json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("JSON body")
}

fn replayed(headers: &HeaderMap) -> bool {
    headers.get(REPLAYED_HEADER).and_then(|v| v.to_str().ok()) == Some("true")
}

/// Installs a real SQLite abort trigger. The next `complete`/`mark_unknown`
/// state transition fails inside SQLite rather than through a test-only flag
/// checked before the statement, matching a genuine store write failure.
async fn fail_state_writes(store: &IdempotencyStore, state: &'static str) {
    let sql = match state {
        "completed" => {
            "CREATE TRIGGER abort_completed_write
             BEFORE UPDATE ON idempotency_keys
             WHEN NEW.state = 'completed'
             BEGIN SELECT RAISE(ABORT, 'injected completed failure'); END"
        }
        "unknown" => {
            "CREATE TRIGGER abort_unknown_write
             BEFORE UPDATE ON idempotency_keys
             WHEN NEW.state = 'unknown'
             BEGIN SELECT RAISE(ABORT, 'injected unknown failure'); END"
        }
        _ => panic!("unsupported state {state}"),
    };
    sqlx::query(sql)
        .execute(&store.inner.as_ref().expect("store").pool)
        .await
        .expect("install abort trigger");
}

async fn handler_500(State(counter): State<Arc<AtomicUsize>>) -> Response {
    counter.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        axum::Json(json!({"message": "handler failed after a side effect"})),
    )
        .into_response()
}

#[derive(Clone)]
struct SlowState {
    count: Arc<AtomicUsize>,
    started: Arc<Notify>,
    release: Arc<Notify>,
}

async fn slow_handler(State(state): State<SlowState>) -> Response {
    state.started.notify_one();
    state.release.notified().await;
    state.count.fetch_add(1, Ordering::SeqCst);
    (StatusCode::CREATED, axum::Json(json!({"created": true}))).into_response()
}

fn idempotent_test_router(ctx: &ServerContext, inner: Router) -> Router {
    Router::new().nest(
        "/api/v2",
        inner.layer(axum::middleware::from_fn_with_state(
            ctx.clone(),
            idempotency_middleware,
        )),
    )
}

async fn setup_admin() -> (std::path::PathBuf, ServerContext, String) {
    let dir = crate::test_support::temp_dir("sito_idem_router");
    let ctx = crate::test_support::mock_context(&dir).await;
    ctx.auth_mgr
        .update_user_password("admin", "not-the-default-password")
        .await;
    ctx.auth_mgr.mark_setup_complete();
    ctx.auth_mgr.consume_setup_token();
    let admin = token(&ctx, Role::Admin).await;
    (dir, ctx, admin)
}

async fn rewrite_count(app: &Router, token: &str) -> usize {
    let (status, _, body) = send(
        app,
        Method::GET,
        "/api/v2/rewrites",
        Some(token),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    json(&body).as_array().expect("array").len()
}

fn store_scope(key: &str) -> Scope {
    Scope {
        principal: "user:test".to_string(),
        method: "POST".to_string(),
        path: "/api/v2/rewrites".to_string(),
        key: key.to_string(),
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{prefix}_{}", rand::random::<u64>()))
}

#[test]
fn test_canonical_request_path_prefers_original_uri() {
    let mut nested = Request::builder()
        .uri("/rewrites")
        .body(Body::empty())
        .unwrap();
    assert_eq!(canonical_request_path(&nested), "/rewrites");
    nested
        .extensions_mut()
        .insert(OriginalUri(axum::http::Uri::from_static(
            "/api/v2/rewrites",
        )));
    assert_eq!(canonical_request_path(&nested), "/api/v2/rewrites");
    assert_eq!(
        allowlist_entry(&Method::POST, &canonical_request_path(&nested))
            .map(|entry| entry.template),
        Some("/api/v2/rewrites")
    );
}

#[test]
fn test_key_validation_and_allowlist() {
    let mut headers = axum::http::HeaderMap::new();
    assert_eq!(idempotency_key(&headers), Ok(None));
    headers.insert(IDEMPOTENCY_KEY_HEADER, HeaderValue::from_static("short"));
    assert_eq!(idempotency_key(&headers), Err(()));
    headers.insert(
        IDEMPOTENCY_KEY_HEADER,
        HeaderValue::from_static(" 3f1c0a0e-8f0d-4a4c-9f7f-2f6a1d0b9c11 "),
    );
    assert_eq!(
        idempotency_key(&headers),
        Ok(Some("3f1c0a0e-8f0d-4a4c-9f7f-2f6a1d0b9c11".to_string()))
    );
    headers.append(
        IDEMPOTENCY_KEY_HEADER,
        HeaderValue::from_static("another-key-value"),
    );
    assert_eq!(idempotency_key(&headers), Err(()));

    assert!(allowlist_entry(&Method::PUT, "/api/v2/config").is_some());
    assert!(allowlist_entry(&Method::POST, "/api/v2/rewrites").is_some());
    assert!(allowlist_entry(&Method::PUT, "/api/v2/rewrites/rw_123").is_some());
    assert!(allowlist_entry(&Method::DELETE, "/api/v2/rewrites/rw_123").is_some());
    assert!(allowlist_entry(&Method::POST, "/api/v2/clients/groups").is_some());
    assert!(allowlist_entry(&Method::PUT, "/api/v2/clients/groups/kids").is_some());
    // Excluded secret-bearing filter-list responses.
    assert!(allowlist_entry(&Method::POST, "/api/v2/filtering/lists").is_none());
    assert!(allowlist_entry(&Method::PUT, "/api/v2/filtering/lists/list-1").is_none());
    assert!(allowlist_entry(&Method::DELETE, "/api/v2/filtering/lists/list-1").is_none());
    assert!(allowlist_entry(&Method::POST, "/api/v2/auth/tokens").is_none());
    assert!(allowlist_entry(&Method::POST, "/api/v2/upstream/test").is_none());
    assert!(allowlist_entry(&Method::GET, "/api/v2/rewrites").is_none());
}

#[test]
fn test_fingerprint_canonicalizes_query_and_hashes_body() {
    let a = request_fingerprint(
        &Method::POST,
        "/api/v2/rewrites",
        "b=2&a=1",
        REWRITE_BODY.as_bytes(),
    );
    let b = request_fingerprint(
        &Method::POST,
        "/api/v2/rewrites",
        "a=1&b=2",
        REWRITE_BODY.as_bytes(),
    );
    assert_eq!(a, b, "query order must not change the fingerprint");
    let c = request_fingerprint(
        &Method::PUT,
        "/api/v2/rewrites",
        "a=1&b=2",
        REWRITE_BODY.as_bytes(),
    );
    assert_ne!(a, c, "method must be part of the fingerprint");
    let d = request_fingerprint(
        &Method::POST,
        "/api/v2/rewrites",
        "a=1&b=2",
        b"{\"domain\":\"x.lan\"}",
    );
    assert_ne!(a, d, "body bytes must be part of the fingerprint");
}

#[test]
fn test_safe_headers_exclude_credentials() {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(
        header::LOCATION,
        HeaderValue::from_static("/api/v2/rewrites/1"),
    );
    headers.insert(header::ETAG, HeaderValue::from_static("\"abc\""));
    headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_static("session=secret"),
    );
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer secret"),
    );
    headers.insert("x-reauth-token", HeaderValue::from_static("reauth-secret"));
    let stored = safe_response_headers(&headers, false);
    let names: Vec<&str> = stored
        .values
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(names, vec!["content-type", "location", "etag"]);
    let serialized = serde_json::to_string(&stored).unwrap();
    assert!(!serialized.contains("secret"), "{serialized}");
}

#[tokio::test]
async fn test_store_scope_isolation_expiry_and_replay() {
    let dir = temp_dir("sito_idem_store");
    let path = dir.join("idempotency.db");
    let store = IdempotencyStore::open(&path).await.unwrap();
    let scope = store_scope("key-0001");
    let fingerprint = "fp-1";

    assert!(matches!(
        store.begin(&scope, fingerprint, 3600, 100).await.unwrap(),
        BeginOutcome::New
    ));
    store
        .complete(
            &scope,
            201,
            &StoredHeaders {
                values: vec![("content-type".to_string(), "application/json".to_string())],
                response_too_large: false,
            },
            b"{\"ok\":true}",
        )
        .await
        .unwrap();

    let replay = store.begin(&scope, fingerprint, 3600, 100).await.unwrap();
    assert!(matches!(replay, BeginOutcome::Replay(_)));
    if let BeginOutcome::Replay(replay) = replay {
        assert_eq!(replay.status, 201);
        assert_eq!(replay.body.as_deref(), Some(b"{\"ok\":true}".as_slice()));
    }

    // Different principal/method/path is a different operation.
    for mut other in [
        Scope {
            principal: "user:other".to_string(),
            ..scope.clone()
        },
        Scope {
            method: "PUT".to_string(),
            ..scope.clone()
        },
        Scope {
            path: "/api/v2/clients/groups".to_string(),
            ..scope.clone()
        },
    ] {
        other.key = "key-0001".to_string();
        assert!(matches!(
            store.begin(&other, fingerprint, 3600, 100).await.unwrap(),
            BeginOutcome::New
        ));
    }

    // Expired records are treated as new.
    let expired = store_scope("key-0002");
    assert!(matches!(
        store.begin(&expired, fingerprint, 3600, 100).await.unwrap(),
        BeginOutcome::New
    ));
    sqlx::query("UPDATE idempotency_keys SET expires_unix = 0 WHERE idem_key = 'key-0002'")
        .execute(&store.inner.as_ref().unwrap().pool)
        .await
        .unwrap();
    assert!(matches!(
        store.begin(&expired, fingerprint, 3600, 100).await.unwrap(),
        BeginOutcome::New
    ));

    store.cleanup(100).await.unwrap();
    drop(store);

    // A reopened store still replays completed records.
    let reopened = IdempotencyStore::open(&path).await.unwrap();
    assert!(matches!(
        reopened
            .begin(&scope, fingerprint, 3600, 100)
            .await
            .unwrap(),
        BeginOutcome::Replay(_)
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_store_pending_becomes_unknown_and_never_reclaims() {
    let dir = temp_dir("sito_idem_unknown_store");
    let store = IdempotencyStore::open(dir.join("idempotency.db"))
        .await
        .unwrap();
    let scope = store_scope("key-unknown");
    assert!(matches!(
        store.begin(&scope, "fp", 3600, 100).await.unwrap(),
        BeginOutcome::New
    ));
    sqlx::query("UPDATE idempotency_keys SET created_unix = created_unix - 61")
        .execute(&store.inner.as_ref().unwrap().pool)
        .await
        .unwrap();
    for _ in 0..2 {
        assert!(matches!(
            store.begin(&scope, "fp", 3600, 100).await.unwrap(),
            BeginOutcome::Unknown(None)
        ));
    }
    // The unknown marker survives cleanup while it is inside its TTL.
    store.cleanup(100).await.unwrap();
    assert!(matches!(
        store.begin(&scope, "fp", 3600, 100).await.unwrap(),
        BeginOutcome::Unknown(None)
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_cleanup_promotes_stale_pending_without_extending_ttl() {
    let dir = temp_dir("sito_idem_promote_pending");
    let store = IdempotencyStore::open(dir.join("idempotency.db"))
        .await
        .unwrap();
    let scope = store_scope("key-stale-pending");
    assert!(matches!(
        store.begin(&scope, "fp", 3600, 100).await.unwrap(),
        BeginOutcome::New
    ));
    sqlx::query("UPDATE idempotency_keys SET created_unix = created_unix - 120")
        .execute(&store.inner.as_ref().unwrap().pool)
        .await
        .unwrap();
    let expires_before: i64 =
        sqlx::query_scalar("SELECT expires_unix FROM idempotency_keys WHERE idem_key = ?")
            .bind(&scope.key)
            .fetch_one(&store.inner.as_ref().unwrap().pool)
            .await
            .unwrap();

    store.cleanup(100).await.unwrap();
    let (state, status, expires_after): (String, Option<i64>, i64) = sqlx::query_as(
        "SELECT state, status, expires_unix FROM idempotency_keys WHERE idem_key = ?",
    )
    .bind(&scope.key)
    .fetch_one(&store.inner.as_ref().unwrap().pool)
    .await
    .unwrap();
    assert_eq!(state, "unknown");
    assert_eq!(status, None);
    assert_eq!(
        expires_after, expires_before,
        "promotion must not extend the creation TTL"
    );
    assert!(matches!(
        store.begin(&scope, "fp", 3600, 100).await.unwrap(),
        BeginOutcome::Unknown(None)
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_cleanup_is_bounded_to_one_thousand_rows_per_sweep() {
    let dir = temp_dir("sito_idem_bounded_sweep");
    let store = IdempotencyStore::open(dir.join("idempotency.db"))
        .await
        .unwrap();
    let pool = &store.inner.as_ref().unwrap().pool;
    let mut tx = pool.begin().await.unwrap();
    for index in 0..=CLEANUP_BATCH_LIMIT {
        sqlx::query(
            "INSERT INTO idempotency_keys
             (principal, method, path, idem_key, fingerprint, state, created_unix, expires_unix)
             VALUES ('user:test', 'POST', '/api/v2/rewrites', ?, 'fp', 'completed', 0, 0)",
        )
        .bind(format!("key-expired-{index}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    assert_eq!(
        store.count().await,
        i64::try_from(CLEANUP_BATCH_LIMIT).unwrap() + 1
    );

    store.cleanup(100_000).await.unwrap();
    assert_eq!(
        store.count().await,
        1,
        "one sweep must delete at most {CLEANUP_BATCH_LIMIT} rows"
    );
    store.cleanup(100_000).await.unwrap();
    assert_eq!(store.count().await, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_store_full_never_evicts_unknown_markers() {
    let dir = temp_dir("sito_idem_store_full_unknown");
    let store = IdempotencyStore::open(dir.join("idempotency.db"))
        .await
        .unwrap();
    for index in 0..2 {
        let scope = store_scope(&format!("key-unknown-{index}"));
        store
            .mark_unknown(&scope, "fp", 3600, Some(500))
            .await
            .unwrap();
    }
    store.cleanup(2).await.unwrap();
    assert_eq!(store.count().await, 2, "unknown rows are not evicted");
    assert!(matches!(
        store
            .begin(&store_scope("key-new-at-cap"), "fp", 3600, 2)
            .await
            .unwrap(),
        BeginOutcome::StoreFull
    ));
    let unknown: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM idempotency_keys WHERE state = 'unknown'")
            .fetch_one(&store.inner.as_ref().unwrap().pool)
            .await
            .unwrap();
    assert_eq!(unknown, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_mark_unknown_does_not_extend_creation_ttl() {
    let dir = temp_dir("sito_idem_unknown_ttl");
    let store = IdempotencyStore::open(dir.join("idempotency.db"))
        .await
        .unwrap();
    let scope = store_scope("key-unknown-ttl");
    assert!(matches!(
        store.begin(&scope, "fp", 3600, 100).await.unwrap(),
        BeginOutcome::New
    ));
    sqlx::query(
        "UPDATE idempotency_keys
         SET created_unix = created_unix - 100, expires_unix = expires_unix - 100",
    )
    .execute(&store.inner.as_ref().unwrap().pool)
    .await
    .unwrap();
    let expires_before: i64 =
        sqlx::query_scalar("SELECT expires_unix FROM idempotency_keys WHERE idem_key = ?")
            .bind(&scope.key)
            .fetch_one(&store.inner.as_ref().unwrap().pool)
            .await
            .unwrap();
    store
        .mark_unknown(&scope, "fp", 3600, Some(500))
        .await
        .unwrap();
    let expires_after: i64 =
        sqlx::query_scalar("SELECT expires_unix FROM idempotency_keys WHERE idem_key = ?")
            .bind(&scope.key)
            .fetch_one(&store.inner.as_ref().unwrap().pool)
            .await
            .unwrap();
    assert_eq!(expires_after, expires_before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_store_file_modes_and_cap_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("sito_idem_modes");
    let path = dir.join("idempotency.db");
    let store = IdempotencyStore::open(&path).await.unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600,
        "idempotency.db must be 0600"
    );
    for index in 0..3 {
        let scope = store_scope(&format!("key-cap-{index}"));
        store.begin(&scope, "fp", 3600, 3).await.unwrap();
        store
            .complete(&scope, 200, &StoredHeaders::default(), b"ok")
            .await
            .unwrap();
    }
    for suffix in ["", "-wal", "-shm"] {
        let candidate = PathBuf::from(format!("{}{suffix}", path.display()));
        if candidate.exists() {
            assert_eq!(
                std::fs::metadata(&candidate).unwrap().permissions().mode() & 0o777,
                0o600,
                "{} must be 0600",
                candidate.display()
            );
        }
    }
    assert_eq!(store.count().await, 3);
    store.cleanup(2).await.unwrap();
    assert!(store.count().await <= 2, "cleanup must enforce the cap");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_disabled_store_fails_closed_for_keyed_requests() {
    let store = IdempotencyStore::disabled();
    assert!(matches!(
        store.begin(&store_scope("key-0001"), "fp", 3600, 100).await,
        Err(StoreError::Unavailable)
    ));
}

#[tokio::test]
async fn test_same_key_and_body_replays_without_second_effect() {
    let dir = crate::test_support::temp_dir("sito_idem_replay");
    let ctx = crate::test_support::mock_context(&dir).await;
    ctx.auth_mgr
        .update_user_password("admin", "not-the-default-password")
        .await;
    ctx.auth_mgr.mark_setup_complete();
    ctx.auth_mgr.consume_setup_token();
    let admin = token(&ctx, Role::Admin).await;
    let app = crate::create_router(ctx.clone());

    let key = "3f1c0a0e-8f0d-4a4c-9f7f-2f6a1d0b9c11";
    let (first_status, _, first_body) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(first_status, StatusCode::CREATED);
    let (second_status, headers, second_body) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(second_status, StatusCode::CREATED);
    assert_eq!(first_body, second_body, "the exact body must be replayed");
    assert_eq!(
        headers.get(REPLAYED_HEADER).and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(rewrite_count(&app, &admin).await, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_same_key_different_body_conflicts_without_second_effect() {
    let dir = crate::test_support::temp_dir("sito_idem_reused");
    let ctx = crate::test_support::mock_context(&dir).await;
    ctx.auth_mgr
        .update_user_password("admin", "not-the-default-password")
        .await;
    ctx.auth_mgr.mark_setup_complete();
    ctx.auth_mgr.consume_setup_token();
    let admin = token(&ctx, Role::Admin).await;
    let app = crate::create_router(ctx.clone());

    let key = "key-reused-0001";
    let (status, _, _) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _, body) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(r#"{"domain":"printer.lan","record_type":"A","answer":"10.0.0.2"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(json(&body)["type"], "urn:sito:api:idempotency_key_reused");
    assert_eq!(rewrite_count(&app, &admin).await, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_parallel_duplicates_one_pending_and_one_new() {
    let dir = temp_dir("sito_idem_parallel");
    let store = IdempotencyStore::open(dir.join("idempotency.db"))
        .await
        .unwrap();
    let scope = store_scope("key-parallel");
    let (first, second) = tokio::join!(
        store.begin(&scope, "fp", 3600, 100),
        store.begin(&scope, "fp", 3600, 100)
    );
    let first = first.unwrap();
    let second = second.unwrap();
    let new = usize::from(matches!(first, BeginOutcome::New))
        + usize::from(matches!(second, BeginOutcome::New));
    let in_progress = usize::from(matches!(first, BeginOutcome::InProgress))
        + usize::from(matches!(second, BeginOutcome::InProgress));
    assert_eq!((new, in_progress), (1, 1), "{first:?} / {second:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_expired_key_executes_again() {
    let dir = crate::test_support::temp_dir("sito_idem_expired");
    let ctx = crate::test_support::mock_context(&dir).await;
    ctx.auth_mgr
        .update_user_password("admin", "not-the-default-password")
        .await;
    ctx.auth_mgr.mark_setup_complete();
    ctx.auth_mgr.consume_setup_token();
    let admin = token(&ctx, Role::Admin).await;
    let app = crate::create_router(ctx.clone());
    let key = "key-expired-001";

    assert_eq!(
        send(
            &app,
            Method::POST,
            "/api/v2/rewrites",
            Some(&admin),
            Some(key),
            Some(REWRITE_BODY)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    sqlx::query("UPDATE idempotency_keys SET expires_unix = 0")
        .execute(&ctx.idempotency.inner.as_ref().unwrap().pool)
        .await
        .unwrap();
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/api/v2/rewrites",
            Some(&admin),
            Some(key),
            Some(REWRITE_BODY)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(rewrite_count(&app, &admin).await, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_scope_isolation_between_principals() {
    let dir = crate::test_support::temp_dir("sito_idem_principal");
    let ctx = crate::test_support::mock_context(&dir).await;
    ctx.auth_mgr
        .update_user_password("admin", "not-the-default-password")
        .await;
    ctx.auth_mgr.mark_setup_complete();
    ctx.auth_mgr.consume_setup_token();
    let first = token(&ctx, Role::Admin).await;
    let second = token(&ctx, Role::Admin).await;
    let app = crate::create_router(ctx.clone());
    let key = "key-principal-01";

    for token in [&first, &second] {
        let (status, _, _) = send(
            &app,
            Method::POST,
            "/api/v2/rewrites",
            Some(token),
            Some(key),
            Some(REWRITE_BODY),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    assert_eq!(rewrite_count(&app, &first).await, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_body_over_one_mib_is_413_without_a_row() {
    let dir = crate::test_support::temp_dir("sito_idem_body");
    let ctx = crate::test_support::mock_context(&dir).await;
    ctx.auth_mgr
        .update_user_password("admin", "not-the-default-password")
        .await;
    ctx.auth_mgr.mark_setup_complete();
    ctx.auth_mgr.consume_setup_token();
    let admin = token(&ctx, Role::Admin).await;
    let app = crate::create_router(ctx.clone());
    let body = format!(
        r#"{{"domain":"big.lan","record_type":"A","answer":"{}"}}"#,
        "a".repeat(MAX_BODY_BYTES)
    );

    let (status, _, response) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some("key-too-large-1"),
        Some(&body),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        json(&response)["type"],
        "urn:sito:api:idempotency_body_too_large"
    );
    assert_eq!(ctx.idempotency.count().await, 0);
    assert_eq!(rewrite_count(&app, &admin).await, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_disabled_kill_switch_ignores_the_header() {
    let dir = crate::test_support::temp_dir("sito_idem_disabled");
    let ctx = crate::test_support::mock_context(&dir).await;
    ctx.auth_mgr
        .update_user_password("admin", "not-the-default-password")
        .await;
    ctx.auth_mgr.mark_setup_complete();
    ctx.auth_mgr.consume_setup_token();
    let admin = token(&ctx, Role::Admin).await;
    let mut config = (*ctx.config.load_full()).clone();
    let mut web = config
        .web
        .clone()
        .unwrap_or_else(|| toml::Value::Table(toml::Table::new()));
    web.as_table_mut().unwrap().insert(
        "idempotency_enabled".to_string(),
        toml::Value::Boolean(false),
    );
    config.web = Some(web);
    ctx.set_config(config);
    let app = crate::create_router(ctx.clone());
    let key = "key-disabled-01";

    for _ in 0..2 {
        let (status, _, _) = send(
            &app,
            Method::POST,
            "/api/v2/rewrites",
            Some(&admin),
            Some(key),
            Some(REWRITE_BODY),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    assert_eq!(rewrite_count(&app, &admin).await, 2);
    assert_eq!(ctx.idempotency.count().await, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_auth_rbac_and_csrf_run_before_the_store() {
    let dir = crate::test_support::temp_dir("sito_idem_auth");
    let ctx = crate::test_support::mock_context(&dir).await;
    ctx.auth_mgr
        .update_user_password("admin", "not-the-default-password")
        .await;
    ctx.auth_mgr.mark_setup_complete();
    ctx.auth_mgr.consume_setup_token();
    let admin = token(&ctx, Role::Admin).await;
    let app = crate::create_router(ctx.clone());

    // Authentication failure wins over an invalid key: no row, 401.
    let (status, _, _) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        None,
        Some("short"),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // A Viewer cannot create a rewrite even with a valid key; no row.
    let viewer = token(&ctx, Role::Viewer).await;
    let (status, _, _) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&viewer),
        Some("key-rbac-0001"),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(ctx.idempotency.count().await, 0);

    // A session mutation without the CSRF token is rejected before the store.
    ctx.auth_mgr
        .create_user(
            "idem-session",
            "correct horse battery staple",
            Role::Operator,
        )
        .await;
    let session = match ctx
        .auth_mgr
        .login("idem-session", "correct horse battery staple", "127.0.0.1")
        .await
    {
        crate::auth::LoginResult::Success(session) => session,
        other => panic!("login failed: {other:?}"),
    };
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v2/rewrites")
        .header(header::COOKIE, format!("sito_session={}", session.id))
        .header(IDEMPOTENCY_KEY_HEADER, "key-csrf-0001")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(REWRITE_BODY))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(ctx.idempotency.count().await, 0);

    // The admin path still works after the rejected attempts.
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/api/v2/rewrites",
            Some(&admin),
            Some("key-ok-000001"),
            Some(REWRITE_BODY)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_completion_failure_returns_unknown_and_never_reexecutes() {
    let dir = crate::test_support::temp_dir("sito_idem_commit_fail");
    let ctx = crate::test_support::mock_context(&dir).await;
    ctx.auth_mgr
        .update_user_password("admin", "not-the-default-password")
        .await;
    ctx.auth_mgr.mark_setup_complete();
    ctx.auth_mgr.consume_setup_token();
    let admin = token(&ctx, Role::Admin).await;
    let app = crate::create_router(ctx.clone());
    let key = "key-commit-fail";

    // Real SQLite write failure: the completed state transition aborts.
    fail_state_writes(&ctx.idempotency, "completed").await;
    let (status, _, body) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(json(&body)["type"], "urn:sito:api:idempotency_unknown");
    assert!(
        json(&body)["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("201")),
        "unknown conflict must carry the known original status: {body:?}"
    );
    assert_eq!(
        rewrite_count(&app, &admin).await,
        1,
        "the handler did run once before the completion failure"
    );

    for _ in 0..2 {
        let (status, _, body) = send(
            &app,
            Method::POST,
            "/api/v2/rewrites",
            Some(&admin),
            Some(key),
            Some(REWRITE_BODY),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json(&body)["type"], "urn:sito:api:idempotency_unknown");
    }
    assert_eq!(
        rewrite_count(&app, &admin).await,
        1,
        "an unknown marker must not let a retry re-run the mutation"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_completion_and_unknown_marker_failure_returns_503() {
    let dir = crate::test_support::temp_dir("sito_idem_marker_fail");
    let ctx = crate::test_support::mock_context(&dir).await;
    ctx.auth_mgr
        .update_user_password("admin", "not-the-default-password")
        .await;
    ctx.auth_mgr.mark_setup_complete();
    ctx.auth_mgr.consume_setup_token();
    let admin = token(&ctx, Role::Admin).await;
    let app = crate::create_router(ctx.clone());
    let key = "key-marker-fail";

    fail_state_writes(&ctx.idempotency, "completed").await;
    fail_state_writes(&ctx.idempotency, "unknown").await;
    let (status, _, body) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        json(&body)["type"],
        "urn:sito:api:idempotency_store_unavailable"
    );
    assert_eq!(rewrite_count(&app, &admin).await, 1);

    // The pending row is not deleted. Until it is promoted, a retry is refused
    // as in-progress rather than executing the mutation again.
    let (status, _, _) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(rewrite_count(&app, &admin).await, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

async fn handler_429(State(counter): State<Arc<AtomicUsize>>) -> Response {
    counter.fetch_add(1, Ordering::SeqCst);
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        axum::Json(json!({"message": "handler rate limited after a side effect"})),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("7"));
    response
}

#[tokio::test]
async fn test_handler_500_returns_original_then_unknown_on_retry() {
    let (dir, ctx, admin) = setup_admin().await;
    let counter = Arc::new(AtomicUsize::new(0));
    let inner = Router::new()
        .route("/rewrites", post(handler_500))
        .with_state(counter.clone());
    let app = idempotent_test_router(&ctx, inner);
    let key = "key-handler-500";

    let (status, _, body) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "the first response must be the handler's real 5xx, not a rewritten 409: {body:?}"
    );
    assert_eq!(json(&body)["message"], "handler failed after a side effect");
    assert_eq!(counter.load(Ordering::SeqCst), 1);

    let row: (String, Option<i64>) =
        sqlx::query_as("SELECT state, status FROM idempotency_keys WHERE idem_key = ?")
            .bind(key)
            .fetch_one(&ctx.idempotency.inner.as_ref().unwrap().pool)
            .await
            .unwrap();
    assert_eq!(row, ("unknown".to_string(), Some(500)));

    let (status, _, body) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(json(&body)["type"], "urn:sito:api:idempotency_unknown");
    assert!(
        json(&body)["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("500")),
        "unknown conflict must carry the handler 5xx status: {body:?}"
    );
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "a handler 5xx must never be retried with the same key"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_handler_429_returns_original_then_unknown_on_retry() {
    let (dir, ctx, admin) = setup_admin().await;
    let counter = Arc::new(AtomicUsize::new(0));
    let inner = Router::new()
        .route("/rewrites", post(handler_429))
        .with_state(counter.clone());
    let app = idempotent_test_router(&ctx, inner);
    let key = "key-handler-429";

    let (status, headers, body) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "the first response must be the handler's real 429: {body:?}"
    );
    assert_eq!(
        json(&body)["message"],
        "handler rate limited after a side effect"
    );
    assert_eq!(
        headers
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("7"),
        "the original handler headers must be preserved"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);

    let row: (String, Option<i64>) =
        sqlx::query_as("SELECT state, status FROM idempotency_keys WHERE idem_key = ?")
            .bind(key)
            .fetch_one(&ctx.idempotency.inner.as_ref().unwrap().pool)
            .await
            .unwrap();
    assert_eq!(row, ("unknown".to_string(), Some(429)));

    let (status, _, body) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(json(&body)["type"], "urn:sito:api:idempotency_unknown");
    assert!(
        json(&body)["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("429")),
        "unknown conflict must carry the handler 429 status: {body:?}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_handler_500_with_unknown_write_failure_returns_503_and_keeps_pending() {
    let (dir, ctx, admin) = setup_admin().await;
    let counter = Arc::new(AtomicUsize::new(0));
    let inner = Router::new()
        .route("/rewrites", post(handler_500))
        .with_state(counter.clone());
    let app = idempotent_test_router(&ctx, inner);
    let key = "key-handler-500-marker-fail";

    fail_state_writes(&ctx.idempotency, "unknown").await;
    let (status, _, body) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        json(&body)["type"],
        "urn:sito:api:idempotency_store_unavailable"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    let state: String = sqlx::query_scalar("SELECT state FROM idempotency_keys WHERE idem_key = ?")
        .bind(key)
        .fetch_one(&ctx.idempotency.inner.as_ref().unwrap().pool)
        .await
        .unwrap();
    assert_eq!(state, "pending", "the pending row must never be deleted");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_http_parallel_duplicate_one_execution_and_one_in_progress() {
    let (dir, ctx, admin) = setup_admin().await;
    let state = SlowState {
        count: Arc::new(AtomicUsize::new(0)),
        started: Arc::new(Notify::new()),
        release: Arc::new(Notify::new()),
    };
    let inner = Router::new()
        .route("/rewrites", post(slow_handler))
        .with_state(state.clone());
    let app = idempotent_test_router(&ctx, inner);
    let key = "key-http-parallel";
    let admin_for_first = admin.clone();

    let first_app = app.clone();
    let first = tokio::spawn(async move {
        first_app
            .oneshot(keyed_request(
                Method::POST,
                "/api/v2/rewrites",
                Some(&admin_for_first),
                Some(key),
                Some(REWRITE_BODY),
            ))
            .await
            .unwrap()
    });
    state.started.notified().await;

    let (second_status, second_headers, second_body) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(second_status, StatusCode::CONFLICT);
    assert_eq!(
        json(&second_body)["type"],
        "urn:sito:api:idempotency_in_progress"
    );
    assert_eq!(
        second_headers
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );

    state.release.notify_one();
    let first_response = first.await.unwrap();
    assert_eq!(first_response.status(), StatusCode::CREATED);
    let first_body = to_bytes(first_response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(json(&first_body)["created"], true);
    assert_eq!(
        state.count.load(Ordering::SeqCst),
        1,
        "only one HTTP request may execute the handler"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_credentials_are_not_persisted() {
    let dir = crate::test_support::temp_dir("sito_idem_secrets");
    let ctx = crate::test_support::mock_context(&dir).await;
    ctx.auth_mgr
        .update_user_password("admin", "not-the-default-password")
        .await;
    ctx.auth_mgr.mark_setup_complete();
    ctx.auth_mgr.consume_setup_token();
    let admin = token(&ctx, Role::Admin).await;
    let app = crate::create_router(ctx.clone());
    let key = "key-secrets-001";

    let (status, _, _) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let pool = &ctx.idempotency.inner.as_ref().unwrap().pool;
    let rows: Vec<(String, Option<String>, Option<Vec<u8>>)> =
        sqlx::query_as("SELECT principal, headers_json, body FROM idempotency_keys")
            .fetch_all(pool)
            .await
            .unwrap();
    assert_eq!(rows.len(), 1);
    let dump = format!("{rows:?}");
    assert!(
        !dump.contains(&admin),
        "the bearer token must not be stored"
    );
    assert!(!dump.to_ascii_lowercase().contains("authorization"));
    assert!(!dump.to_ascii_lowercase().contains("set-cookie"));
    assert!(!dump.to_ascii_lowercase().contains("reauth"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_credential_bearing_upstream_test_is_never_persisted() {
    let dir = crate::test_support::temp_dir("sito_idem_upstream");
    let ctx = crate::test_support::mock_context(&dir).await;
    ctx.auth_mgr
        .update_user_password("admin", "not-the-default-password")
        .await;
    ctx.auth_mgr.mark_setup_complete();
    ctx.auth_mgr.consume_setup_token();
    let admin = token(&ctx, Role::Admin).await;
    let app = crate::create_router(ctx.clone());

    let body = r#"{"servers":["https://user:credential-secret@127.0.0.1:9"]}"#;
    let (status, _, response) = send(
        &app,
        Method::POST,
        "/api/v2/upstream/test",
        Some(&admin),
        Some("key-upstream-1"),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&response).contains("credential-secret"),
        "the handler response may echo the probe target"
    );
    assert_eq!(
        ctx.idempotency.count().await,
        0,
        "upstream/test is not allowlisted and must never be persisted"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// S7: a `GenerationConflict` 409 is terminal for the idempotency key. The
/// retry replays the stored 409 (with `Idempotency-Replayed: true`) and the
/// problem detail tells the client to use a new key instead of retrying the
/// write under the same one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_generation_conflict_idempotency_is_terminal_and_documented() {
    struct BlockingPrepareHooks {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl crate::config_apply::ConfigApplyHooks for BlockingPrepareHooks {
        fn prepare<'a>(
            &'a self,
            cfg: &'a sito_core::config::Config,
            _clients: &'a sito_clients::ClientsConfig,
        ) -> crate::config_apply::PrepareFuture<'a> {
            Box::pin(async move {
                self.entered.notify_one();
                self.release.notified().await;
                Ok(crate::config_apply::PreparedHooks {
                    dnssec_policy: sito_runtime::DnssecPolicy::from_config(&cfg.dns.dnssec),
                    commit: Box::new(()),
                })
            })
        }

        fn commit(
            &self,
            _prepared: crate::config_apply::PreparedHooks,
        ) -> crate::config_apply::ApplyFuture<'_> {
            Box::pin(async { Ok(()) })
        }
    }

    let (dir, ctx, admin) = setup_admin().await;
    tokio::fs::write(&ctx.config_path, CONFIG_V2_BASE)
        .await
        .unwrap();
    ctx.set_config(sito_core::config::Config::from_toml_str(CONFIG_V2_BASE).unwrap());

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let app = crate::router::create_router_with_hooks(
        ctx.clone(),
        crate::config_apply::ApplyHooks::new(Arc::new(BlockingPrepareHooks {
            entered: entered.clone(),
            release: release.clone(),
        })),
    );

    let key = "key-generation-conflict";
    let body = json!({"config_toml": CONFIG_V2_CHANGED}).to_string();

    let request_app = app.clone();
    let request_token = admin.clone();
    let request_body = body.clone();
    let request = tokio::spawn(async move {
        send(
            &request_app,
            Method::PUT,
            "/api/v2/config",
            Some(&request_token),
            Some(key),
            Some(&request_body),
        )
        .await
    });

    tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
        .await
        .expect("the keyed PUT must reach the staging hooks");

    // Advance the runtime generation behind the staged PUT, exactly what a
    // concurrent apply does. The commit then rejects the staged plan with
    // `GenerationConflict`.
    let live = (**ctx.config.load()).clone();
    let plan = sito_runtime::ApplyPlan {
        config: live.clone(),
        clients: Default::default(),
        rewrites: Default::default(),
        filter: Some(ctx.filter.snapshot()),
        group_filters: ctx.filter.group_snapshots(),
        dnssec_policy: sito_runtime::DnssecPolicy::from_config(&live.dns.dnssec),
        cache_policy: live.dns.cache.clone(),
        transport_policy: sito_runtime::TransportPolicy::from(&live),
    };
    ctx.runtime
        .apply_expecting_with(plan, None, async { Ok(()) })
        .await
        .expect("the concurrent generation advance must succeed");

    release.notify_one();
    let (status, headers, first_body) = request.await.expect("request task");
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(!replayed(&headers), "the first response is not a replay");
    let problem = json(&first_body);
    let detail = problem["detail"].as_str().unwrap_or_default();
    assert!(
        detail.contains("new Idempotency-Key"),
        "the 409 must tell the client to use a new key: {detail}"
    );
    assert!(
        detail.contains("same key replays this 409"),
        "the 409 must document the terminal replay behavior: {detail}"
    );

    // The same key and body must replay the stored 409 without executing the
    // handler again (the only handler execution above was the staged attempt
    // that failed before applying or persisting anything).
    let (replay_status, replay_headers, replay_body) = send(
        &app,
        Method::PUT,
        "/api/v2/config",
        Some(&admin),
        Some(key),
        Some(&body),
    )
    .await;
    assert_eq!(replay_status, StatusCode::CONFLICT);
    assert!(
        replayed(&replay_headers),
        "the terminal 409 must be replayed from the idempotency store"
    );
    assert_eq!(
        replay_body, first_body,
        "the replayed 409 body must be byte-identical"
    );
    assert_eq!(
        ctx.config.load().upstream.servers,
        vec!["1.1.1.1".to_string()],
        "neither the conflict nor its replay may apply the rejected document"
    );

    // An unkeyed client has no key to discard: the same conflict must not claim
    // its (nonexistent) Idempotency-Key is terminal.
    let unkeyed_app = app.clone();
    let unkeyed_token = admin.clone();
    let unkeyed_body = body.clone();
    let unkeyed = tokio::spawn(async move {
        send(
            &unkeyed_app,
            Method::PUT,
            "/api/v2/config",
            Some(&unkeyed_token),
            None,
            Some(&unkeyed_body),
        )
        .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
        .await
        .expect("the unkeyed PUT must reach the staging hooks");
    let live = (**ctx.config.load()).clone();
    let plan = sito_runtime::ApplyPlan {
        config: live.clone(),
        clients: Default::default(),
        rewrites: Default::default(),
        filter: Some(ctx.filter.snapshot()),
        group_filters: ctx.filter.group_snapshots(),
        dnssec_policy: sito_runtime::DnssecPolicy::from_config(&live.dns.dnssec),
        cache_policy: live.dns.cache.clone(),
        transport_policy: sito_runtime::TransportPolicy::from(&live),
    };
    ctx.runtime
        .apply_expecting_with(plan, None, async { Ok(()) })
        .await
        .expect("the second generation advance must succeed");
    release.notify_one();
    let (unkeyed_status, _, unkeyed_body) = unkeyed.await.expect("unkeyed request task");
    assert_eq!(unkeyed_status, StatusCode::CONFLICT);
    let unkeyed_problem = json(&unkeyed_body);
    let unkeyed_detail = unkeyed_problem["detail"].as_str().unwrap_or_default();
    assert!(
        unkeyed_detail.contains("retry the write"),
        "an unkeyed conflict must keep the plain retry guidance: {unkeyed_detail}"
    );
    assert!(
        !unkeyed_detail.contains("Idempotency-Key"),
        "an unkeyed client must not be told a key is terminal: {unkeyed_detail}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_put_config_replay_does_not_apply_again() {
    let (dir, ctx, admin) = setup_admin().await;
    tokio::fs::write(&ctx.config_path, CONFIG_V2_BASE)
        .await
        .unwrap();
    ctx.set_config(sito_core::config::Config::from_toml_str(CONFIG_V2_BASE).unwrap());
    let app = crate::create_router(ctx.clone());
    let key = "key-config-replay";
    let body = json!({"config_toml": CONFIG_V2_CHANGED}).to_string();

    let (status, _, first_body) = send(
        &app,
        Method::PUT,
        "/api/v2/config",
        Some(&admin),
        Some(key),
        Some(&body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let persisted = tokio::fs::read_to_string(&ctx.config_path).await.unwrap();
    assert!(
        persisted.contains("servers = [\"9.9.9.9\"]"),
        "the first request must persist the changed config: {persisted}"
    );
    assert_eq!(ctx.config.load().upstream.servers, vec!["9.9.9.9"]);

    // Poison the on-disk file. A replayed request must not re-run the handler,
    // which would rewrite the changed configuration over this sentinel.
    tokio::fs::write(&ctx.config_path, CONFIG_V2_BASE)
        .await
        .unwrap();
    let (status, headers, second_body) = send(
        &app,
        Method::PUT,
        "/api/v2/config",
        Some(&admin),
        Some(key),
        Some(&body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(replayed(&headers));
    assert_eq!(second_body, first_body);
    assert_eq!(
        tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
        CONFIG_V2_BASE,
        "a replay must not execute the config apply again"
    );
    assert_eq!(ctx.config.load().upstream.servers, vec!["9.9.9.9"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_client_group_create_and_update_replay_without_side_effects() {
    let (dir, ctx, admin) = setup_admin().await;
    let app = crate::create_router(ctx.clone());
    let create_key = "key-group-create";
    let create_body = json!({
        "name": "idem-group",
        "description": "first",
        "filtering_enabled": true,
        "parental_control": false,
        "safe_search": false,
        "blocked_services": [],
        "parental_categories": []
    })
    .to_string();

    let (status, _, first_body) = send(
        &app,
        Method::POST,
        "/api/v2/clients/groups",
        Some(&admin),
        Some(create_key),
        Some(&create_body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, headers, second_body) = send(
        &app,
        Method::POST,
        "/api/v2/clients/groups",
        Some(&admin),
        Some(create_key),
        Some(&create_body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(replayed(&headers));
    assert_eq!(second_body, first_body);
    // A real second create would now be a 409 "already exists".
    let (status, _, _) = send(
        &app,
        Method::POST,
        "/api/v2/clients/groups",
        Some(&admin),
        Some("key-group-create-2"),
        Some(&create_body),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let update_key = "key-group-update";
    let update_body = json!({"description": "updated"}).to_string();
    let (status, _, first_update) = send(
        &app,
        Method::PUT,
        "/api/v2/clients/groups/idem-group",
        Some(&admin),
        Some(update_key),
        Some(&update_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, headers, second_update) = send(
        &app,
        Method::PUT,
        "/api/v2/clients/groups/idem-group",
        Some(&admin),
        Some(update_key),
        Some(&update_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(replayed(&headers));
    assert_eq!(second_update, first_update);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_delete_rewrite_replay_does_not_return_not_found() {
    let (dir, ctx, admin) = setup_admin().await;
    let app = crate::create_router(ctx.clone());
    let (status, _, created) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        None,
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = json(&created)["id"].as_str().expect("id").to_string();
    let path = format!("/api/v2/rewrites/{id}");
    let key = "key-delete-replay";

    let (status, _, first_body) =
        send(&app, Method::DELETE, &path, Some(&admin), Some(key), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rewrite_count(&app, &admin).await, 0);

    let (status, headers, second_body) =
        send(&app, Method::DELETE, &path, Some(&admin), Some(key), None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a replay must not execute the delete again and return 404"
    );
    assert!(replayed(&headers));
    assert_eq!(second_body, first_body);
    assert_eq!(rewrite_count(&app, &admin).await, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_allowlist_is_exact() {
    let actual: Vec<(&str, &str)> = ALLOWLIST
        .iter()
        .map(|entry| (entry.method, entry.template))
        .collect();
    assert_eq!(
        actual,
        vec![
            ("PUT", "/api/v2/config"),
            ("POST", "/api/v2/rewrites"),
            ("PUT", "/api/v2/rewrites/{id}"),
            ("DELETE", "/api/v2/rewrites/{id}"),
            ("POST", "/api/v2/clients/groups"),
            ("PUT", "/api/v2/clients/groups/{name}"),
        ]
    );
    assert_eq!(ALLOWLIST.len(), 6);
}

#[tokio::test]
async fn test_large_completed_response_replays_as_unavailable() {
    let (dir, ctx, admin) = setup_admin().await;
    let inner = Router::new().route(
        "/rewrites",
        post(|| async { (StatusCode::OK, "x".repeat(MAX_BODY_BYTES + 1)).into_response() }),
    );
    let app = idempotent_test_router(&ctx, inner);
    let key = "key-large-response";

    let (status, _, body) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "first response body: {}",
        String::from_utf8_lossy(&body[..body.len().min(512)])
    );
    assert_eq!(body.len(), MAX_BODY_BYTES + 1);
    let (state, stored_body): (String, Option<Vec<u8>>) =
        sqlx::query_as("SELECT state, body FROM idempotency_keys WHERE idem_key = ?")
            .bind(key)
            .fetch_one(&ctx.idempotency.inner.as_ref().unwrap().pool)
            .await
            .unwrap();
    assert_eq!(state, "completed");
    assert_eq!(stored_body, None, "over-cap bodies are never stored");

    let (status, _, body) = send(
        &app,
        Method::POST,
        "/api/v2/rewrites",
        Some(&admin),
        Some(key),
        Some(REWRITE_BODY),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        json(&body)["type"],
        "urn:sito:api:idempotency_replay_unavailable"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_openapi_documents_idempotency_only_on_the_allowlist() {
    let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let paths = &document["paths"];
    let mut documented = 0;
    for entry in ALLOWLIST {
        let operation = &paths[entry.template][entry.method.to_ascii_lowercase()];
        let parameters = operation["parameters"].as_array().expect("parameters");
        assert!(
            parameters.iter().any(|parameter| {
                parameter["in"] == "header"
                    && parameter["name"] == IDEMPOTENCY_KEY_HEADER
                    && parameter["required"] == false
            }),
            "{} {} must document the optional Idempotency-Key header",
            entry.method,
            entry.template
        );
        for status in ["400", "409", "413", "503"] {
            assert_eq!(
                operation["responses"][status]["content"]["application/problem+json"]["schema"]["$ref"],
                "#/components/schemas/ProblemDetails",
                "{} {} must document {status} ProblemDetails",
                entry.method,
                entry.template
            );
        }
        assert!(
            operation["responses"]["409"]["headers"]["Retry-After"].is_object(),
            "{} {} must document Retry-After on every allowlisted 409",
            entry.method,
            entry.template
        );
        let description = operation["description"].as_str().unwrap_or_default();
        assert!(
            description.contains("handler 5xx/429")
                && description.contains("returned unchanged on the first response")
                && description.contains("retry with the same key returns 409"),
            "{} {} must document that the first 5xx/429 is returned unchanged and only a retry is 409: {description}",
            entry.method,
            entry.template
        );
        let conflict_description = operation["responses"]["409"]["description"]
            .as_str()
            .unwrap_or_default();
        assert!(
            conflict_description.contains("unknown outcome on retry"),
            "{} {} must document 409 unknown as a retry outcome",
            entry.method,
            entry.template
        );
        let success = operation["responses"]
            .as_object()
            .unwrap()
            .values()
            .any(|response| response["headers"].get(REPLAYED_HEADER).is_some());
        assert!(
            success,
            "{} {} must document a replay header on success",
            entry.method, entry.template
        );
        documented += 1;
    }
    assert_eq!(documented, ALLOWLIST.len());

    for (path, method) in [
        ("/api/v2/filtering/lists", "post"),
        ("/api/v2/filtering/lists/{id}", "put"),
        ("/api/v2/filtering/lists/{id}", "delete"),
        ("/api/v2/auth/tokens", "post"),
        ("/api/v2/auth/users", "post"),
        ("/api/v2/upstream/test", "post"),
        ("/api/v2/rewrites", "get"),
    ] {
        let operation = &paths[path][method];
        assert!(
            operation["parameters"]
                .as_array()
                .is_none_or(|parameters| parameters
                    .iter()
                    .all(|parameter| { parameter["name"] != IDEMPOTENCY_KEY_HEADER })),
            "{method} {path} must not advertise Idempotency-Key"
        );
    }
}
