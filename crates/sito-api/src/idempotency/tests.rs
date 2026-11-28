use super::*;
use crate::auth::token::Role;
use crate::openapi::ApiDoc;
use axum::Router;
use axum::body::to_bytes;
use axum::http::{HeaderMap, Request, header};
use tower::ServiceExt;
use utoipa::OpenApi;

const REWRITE_BODY: &str = r#"{"domain":"printer.lan","record_type":"A","answer":"10.0.0.1"}"#;

async fn token(ctx: &ServerContext, role: Role) -> String {
    ctx.auth_mgr
        .create_token("idempotency-test", role, None)
        .await
        .expect("create token")
        .1
        .token
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    key: Option<&str>,
    body: Option<&str>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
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
    let request = builder
        .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
        .expect("request");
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
            BeginOutcome::Unknown
        ));
    }
    // The unknown marker survives cleanup while it is inside its TTL.
    store.cleanup(100).await.unwrap();
    assert!(matches!(
        store.begin(&scope, "fp", 3600, 100).await.unwrap(),
        BeginOutcome::Unknown
    ));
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
async fn test_completion_failure_leaves_unknown_and_never_reexecutes() {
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

    ctx.idempotency.fail_next_complete();
    let (status, _, _) = send(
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
