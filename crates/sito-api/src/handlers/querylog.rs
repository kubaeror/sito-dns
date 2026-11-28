//! Query log endpoints and WebSocket streaming per section 12.1.

use crate::auth::client_ip::{admin_scheme_config, resolve_client_ip};
use crate::auth::{MaybeConnectInfo, RequireOperator, RequireViewer};
use crate::error::ProblemDetails;
use crate::models::GenericMessageResponse;
use crate::security::validate_websocket_origin;
use crate::state::ServerContext;
use axum::Json;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use sito_stats::{
    DEFAULT_QUERYLOG_LIMIT as STATS_DEFAULT_QUERYLOG_LIMIT,
    MAX_QUERYLOG_LIMIT as STATS_MAX_QUERYLOG_LIMIT, QueryLogFilter, QueryLogPage, StatsError,
};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use utoipa::IntoParams;

/// Hard cap on the number of query-log rows returned by a REST request.
pub const MAX_QUERYLOG_LIMIT: usize = STATS_MAX_QUERYLOG_LIMIT;
/// Default number of rows when no `limit` is supplied.
pub const DEFAULT_QUERYLOG_LIMIT: usize = STATS_DEFAULT_QUERYLOG_LIMIT;
/// Maximum REST query-log requests per client IP within `REST_RATE_WINDOW`.
const REST_RATE_LIMIT: u32 = 120;
const REST_RATE_WINDOW: Duration = Duration::from_secs(60);
/// Maximum tracked client IPs in the REST rate limiter. Bounds memory when
/// many distinct (possibly spoofed) addresses hit the endpoint.
const MAX_REST_RATE_BUCKETS: usize = 8_192;
/// Maximum WebSocket entries forwarded per second (excess entries are dropped
/// to keep one slow viewer from pinning a CPU).
const WS_MAX_ENTRIES_PER_SECOND: u32 = 200;

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
pub struct QueryLogQueryParams {
    pub client: Option<String>,
    pub domain: Option<String>,
    pub status: Option<String>,
    pub qtype: Option<u16>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    /// Opaque, server-keyed v2 cursor from the previous response's
    /// `next_cursor`.
    ///
    /// Tamper-evident: the version, position and filter binding are covered by
    /// an HMAC-SHA256 tag. Bound to the other filter parameters: reusing it
    /// with a different filter set returns `400 Bad Request`. Treat it as an
    /// uninterpreted string; its internal format may change.
    pub cursor: Option<String>,
    /// Page size, clamped to `1..=500`. Defaults to `50`.
    pub limit: Option<usize>,
}

/// Query parameters for clearing the log.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
pub struct ClearQueryLogParams {
    /// Preserve `stats_hourly` rollups (the old “fold into aggregates”
    /// behavior). Defaults to `false`: both detailed rows and rollups are
    /// erased.
    #[serde(default)]
    pub keep_aggregates: bool,
}

fn rest_rate_limiter() -> &'static Mutex<HashMap<String, (Instant, u32)>> {
    static LIMITER: OnceLock<Mutex<HashMap<String, (Instant, u32)>>> = OnceLock::new();
    LIMITER.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns true when the client exceeded the REST query-log rate limit.
fn rest_rate_limited(client_ip: &str) -> bool {
    let mut buckets = rest_rate_limiter()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    buckets.retain(|_, (start, _)| now.duration_since(*start) <= REST_RATE_WINDOW);
    if buckets.len() >= MAX_REST_RATE_BUCKETS && !buckets.contains_key(client_ip) {
        // Evict one (typically stale) bucket to keep the table bounded.
        if let Some(victim) = buckets.keys().next().cloned() {
            buckets.remove(&victim);
        }
    }
    let entry = buckets.entry(client_ip.to_string()).or_insert((now, 0));
    if now.duration_since(entry.0) > REST_RATE_WINDOW {
        *entry = (now, 0);
    }
    entry.1 = entry.1.saturating_add(1);
    entry.1 > REST_RATE_LIMIT
}

/// Error type for the query-log REST handler.
///
/// Rate-limit responses carry `Retry-After` so a polling UI backs off instead
/// of immediately retrying the paginated query. Other failures remain plain
/// RFC 7807 problem details.
#[derive(Debug)]
pub enum QueryLogHandlerError {
    Problem(ProblemDetails),
    RateLimited(ProblemDetails),
}

impl IntoResponse for QueryLogHandlerError {
    fn into_response(self) -> Response {
        match self {
            Self::Problem(problem) => problem.into_response(),
            Self::RateLimited(problem) => problem.into_response_with_retry_after(),
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/v2/querylog",
    params(QueryLogQueryParams),
    responses(
        (status = 200, description = "Query logs retrieved with cursor pagination", body = QueryLogPage),
        (status = 400, description = "Invalid or filter-mismatched cursor", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails),
        (status = 429, description = "Rate limited", body = ProblemDetails,
            headers(("Retry-After", description = "Seconds to wait before retrying"))),
        (status = 500, description = "Query log could not be read", body = ProblemDetails)
    ),
    tag = "QueryLog",
    security(("bearer_auth" = []), ("cookie_auth" = [])),
)]
pub async fn get_querylog(
    _viewer: RequireViewer,
    State(ctx): State<ServerContext>,
    MaybeConnectInfo(peer_addr): MaybeConnectInfo,
    headers: HeaderMap,
    Query(params): Query<QueryLogQueryParams>,
) -> Result<Json<QueryLogPage>, QueryLogHandlerError> {
    let config = ctx.config.load();
    let trusted_proxies = config.get_web_config().trusted_proxies.clone();
    drop(config);
    let client_ip = resolve_client_ip(peer_addr, &headers, &trusted_proxies);
    if rest_rate_limited(&client_ip) {
        return Err(QueryLogHandlerError::RateLimited(
            ProblemDetails::too_many_requests("Too many query-log requests. Please slow down."),
        ));
    }

    let limit = params
        .limit
        .unwrap_or(DEFAULT_QUERYLOG_LIMIT)
        .clamp(1, MAX_QUERYLOG_LIMIT);
    let filter = QueryLogFilter {
        client: params.client,
        domain: params.domain,
        status: params.status,
        qtype: params.qtype,
        from: params.from,
        to: params.to,
        cursor: params.cursor,
        limit: Some(limit),
    };

    let page = ctx
        .stats_db
        .query_logs(&filter)
        .await
        .map_err(|e| match e {
            StatsError::InvalidCursor(message) => {
                QueryLogHandlerError::Problem(ProblemDetails::bad_request(message))
            }
            other => {
                QueryLogHandlerError::Problem(ProblemDetails::internal_error(other.to_string()))
            }
        })?;
    Ok(Json(page))
}

#[utoipa::path(
    delete,
    path = "/api/v2/querylog",
    params(ClearQueryLogParams),
    responses(
        (status = 200, description = "Query log cleared successfully", body = GenericMessageResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails),
        (status = 500, description = "Query log could not be cleared", body = ProblemDetails)
    ),
    tag = "QueryLog",
    security(("bearer_auth" = []), ("cookie_auth" = [])),
)]
pub async fn delete_querylog(
    _operator: RequireOperator,
    headers: HeaderMap,
    State(ctx): State<ServerContext>,
    Query(params): Query<ClearQueryLogParams>,
) -> Result<Response, ProblemDetails> {
    let rollup_client_names = ctx.config.load().get_stats_config().rollup_client_names;
    let affected = ctx
        .stats_db
        .delete_query_logs_with_policy(params.keep_aggregates, rollup_client_names)
        .await
        .map_err(|e| ProblemDetails::internal_error(e.to_string()))?;

    if headers.contains_key("hx-request") {
        return Ok(axum::response::Html(
            "<tr><td colspan='6' class='text-muted text-center py-4'>No queries recorded yet</td></tr>",
        )
        .into_response());
    }

    Ok(Json(GenericMessageResponse {
        message: format!("Successfully deleted {affected} query log entries"),
    })
    .into_response())
}

/// POST alias for `DELETE /api/v2/querylog` (older UI clients).
#[utoipa::path(
    post,
    path = "/api/v2/querylog/clear",
    params(ClearQueryLogParams),
    responses(
        (status = 200, description = "Query log cleared successfully", body = GenericMessageResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails),
        (status = 500, description = "Query log could not be cleared", body = ProblemDetails)
    ),
    tag = "QueryLog",
    security(("bearer_auth" = []), ("cookie_auth" = [])),
)]
pub async fn clear_querylog(
    operator: RequireOperator,
    headers: HeaderMap,
    State(ctx): State<ServerContext>,
    Query(params): Query<ClearQueryLogParams>,
) -> Result<Response, ProblemDetails> {
    delete_querylog(operator, headers, State(ctx), Query(params)).await
}

/// WebSocket live tail endpoint streaming query log entries in real-time.
///
/// The Origin header is validated before the upgrade: `null` and cross-origin
/// handshakes are rejected, and a session-authenticated browser request must
/// send a same-origin `Origin`. Bearer-token clients are not browser-ambient
/// and may omit it. The legacy `?token=` query parameter is not accepted.
#[utoipa::path(
    get,
    path = "/api/v2/querylog/stream",
    responses(
        (status = 101, description = "WebSocket upgrade accepted; query log entries stream as JSON text frames"),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden (including cross-origin/Origin: null)", body = ProblemDetails)
    ),
    tag = "QueryLog",
    security(("bearer_auth" = []), ("cookie_auth" = [])),
)]
pub async fn stream_querylog(
    ws: WebSocketUpgrade,
    RequireViewer(viewer): RequireViewer,
    State(ctx): State<ServerContext>,
    MaybeConnectInfo(peer): MaybeConnectInfo,
    headers: HeaderMap,
) -> Result<Response, ProblemDetails> {
    let config = ctx.config.load();
    let trusted_proxies = config.get_web_config().trusted_proxies.clone();
    let scheme = admin_scheme_config(config.web.as_ref());
    drop(config);

    validate_websocket_origin(
        &headers,
        peer,
        &trusted_proxies,
        &scheme,
        viewer.token_id.is_some(),
    )
    .map_err(ProblemDetails::forbidden)?;

    Ok(ws.on_upgrade(move |socket| handle_live_tail(socket, ctx)))
}

async fn handle_live_tail(mut socket: WebSocket, ctx: ServerContext) {
    let mut rx = ctx.querylog_sender.subscribe();
    let mut window_start = Instant::now();
    let mut window_count: u32 = 0;
    loop {
        tokio::select! {
            entry = rx.recv() => {
                match entry {
                    Ok(entry) => {
                        let now = Instant::now();
                        if now.duration_since(window_start) >= Duration::from_secs(1) {
                            window_start = now;
                            window_count = 0;
                        }
                        if window_count >= WS_MAX_ENTRIES_PER_SECOND {
                            // Drop excess entries instead of stalling the sender.
                            continue;
                        }
                        window_count += 1;
                        if let Ok(json) = serde_json::to_string(&entry)
                            && socket.send(Message::Text(json.into())).await.is_err() {
                                break;
                            }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => break,
                }
            }
            msg = socket.recv() => {
                if msg.is_none() {
                    break;
                }
            }
        }
    }
    let _ = socket.send(Message::Close(None)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rest_rate_limiter_blocks_after_budget() {
        let ip = "203.0.113.201";
        for _ in 0..REST_RATE_LIMIT {
            assert!(!rest_rate_limited(ip));
        }
        assert!(rest_rate_limited(ip));
        // A different client is unaffected.
        assert!(!rest_rate_limited("198.51.100.201"));
    }

    #[test]
    fn test_limit_clamping() {
        assert_eq!(0usize.clamp(1, MAX_QUERYLOG_LIMIT), 1);
        assert_eq!(usize::MAX.clamp(1, MAX_QUERYLOG_LIMIT), MAX_QUERYLOG_LIMIT);
    }

    /// Deferred D4a: the query-log 429 must carry `Retry-After` like the stats
    /// endpoints, so a polling UI backs off instead of retrying immediately.
    #[tokio::test]
    async fn test_querylog_rate_limit_response_has_retry_after() {
        use crate::auth::token::Role;
        use crate::auth::{AuthUser, MaybeConnectInfo, RequireViewer};

        let temp_dir = crate::test_support::temp_dir("sito_querylog_429");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        // Fixed, otherwise unused address: the rate limiter is process-global
        // and the other querylog test uses 198.51.100.201.
        let client_ip = "198.51.100.250";
        for _ in 0..REST_RATE_LIMIT {
            assert!(!rest_rate_limited(client_ip));
        }

        let viewer = RequireViewer(AuthUser {
            username: "viewer".to_string(),
            role: Role::Viewer,
            token_id: None,
            owner: None,
        });
        let peer = std::net::SocketAddr::from(([198, 51, 100, 250], 12_345));
        let Err(error) = get_querylog(
            viewer,
            State(ctx),
            MaybeConnectInfo(Some(peer)),
            HeaderMap::new(),
            Query(QueryLogQueryParams::default()),
        )
        .await
        else {
            panic!("the exhausted query-log budget must return 429");
        };

        let response = error.into_response();
        assert_eq!(response.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .unwrap(),
            "1",
            "query-log 429 responses must advertise the retry window"
        );

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_querylog_page_shape_and_cursor_contract() {
        use crate::auth::token::Role;
        use crate::auth::{AuthUser, MaybeConnectInfo, RequireViewer};

        let temp_dir = crate::test_support::temp_dir("sito_querylog_page");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let now = chrono::Utc::now().timestamp_millis();
        let entries: Vec<_> = (0..3)
            .map(|i| {
                sito_stats::QueryLogEntry::new(
                    now + i,
                    "192.0.2.60",
                    None,
                    format!("page-{i}.example"),
                    1,
                    Some(0),
                    "allowed",
                    "udp",
                )
            })
            .collect();
        ctx.stats_db.insert_batch(&entries).await.unwrap();

        let viewer = || {
            RequireViewer(AuthUser {
                username: "viewer".to_string(),
                role: Role::Viewer,
                token_id: None,
                owner: None,
            })
        };
        let peer = std::net::SocketAddr::from(([198, 51, 100, 251], 12_345));

        let first = get_querylog(
            viewer(),
            State(ctx.clone()),
            MaybeConnectInfo(Some(peer)),
            HeaderMap::new(),
            Query(QueryLogQueryParams {
                limit: Some(2),
                ..Default::default()
            }),
        )
        .await
        .expect("first page");
        assert_eq!(first.0.items.len(), 2);
        let cursor = first.0.next_cursor.clone().expect("another page exists");
        assert_eq!(
            first.0.items[0].qname, "page-2.example",
            "the API must return newest rows first"
        );

        let json = serde_json::to_value(&first.0).unwrap();
        assert!(json.get("items").is_some(), "response must expose items");
        assert!(json.get("next_cursor").is_some());
        assert!(
            json.get("entries").is_none() && json.get("total_count").is_none(),
            "the old entries/total_count shape must be gone: {json}"
        );

        let second = get_querylog(
            viewer(),
            State(ctx.clone()),
            MaybeConnectInfo(Some(peer)),
            HeaderMap::new(),
            Query(QueryLogQueryParams {
                limit: Some(2),
                cursor: Some(cursor.clone()),
                ..Default::default()
            }),
        )
        .await
        .expect("second page");
        assert_eq!(second.0.items.len(), 1);
        assert!(
            second.0.next_cursor.is_none(),
            "the last page must report a null cursor"
        );

        // The cursor is filter-bound; replaying it under another filter is a
        // clear 400 rather than a silently wrong page.
        let Err(error) = get_querylog(
            viewer(),
            State(ctx.clone()),
            MaybeConnectInfo(Some(peer)),
            HeaderMap::new(),
            Query(QueryLogQueryParams {
                limit: Some(2),
                cursor: Some(cursor),
                status: Some("blocked".into()),
                ..Default::default()
            }),
        )
        .await
        else {
            panic!("a filter-mismatched cursor must be rejected");
        };
        let response = error.into_response();
        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&body);
        assert!(
            body.contains("filter set"),
            "the 400 should explain the cursor/filter mismatch: {body}"
        );

        // A syntactically invalid cursor is also a 400.
        let Err(error) = get_querylog(
            viewer(),
            State(ctx.clone()),
            MaybeConnectInfo(Some(peer)),
            HeaderMap::new(),
            Query(QueryLogQueryParams {
                cursor: Some("not a cursor!!".into()),
                ..Default::default()
            }),
        )
        .await
        else {
            panic!("a malformed cursor must be rejected");
        };
        assert_eq!(
            error.into_response().status(),
            axum::http::StatusCode::BAD_REQUEST
        );

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    /// R-20: the API reports a tampered cursor and the retired unkeyed v1
    /// format as `400 Problem Details`, never as an accepted position.
    #[tokio::test]
    async fn test_querylog_rejects_tampered_and_legacy_cursor() {
        use crate::auth::token::Role;
        use crate::auth::{AuthUser, MaybeConnectInfo, RequireViewer};
        use base64::Engine as _;
        use base64::prelude::BASE64_URL_SAFE_NO_PAD;

        let temp_dir = crate::test_support::temp_dir("sito_querylog_tamper");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let now = chrono::Utc::now().timestamp_millis();
        let entries: Vec<_> = (0..2)
            .map(|i| {
                sito_stats::QueryLogEntry::new(
                    now + i,
                    "192.0.2.61",
                    None,
                    format!("tamper-{i}.example"),
                    1,
                    Some(0),
                    "allowed",
                    "udp",
                )
            })
            .collect();
        ctx.stats_db.insert_batch(&entries).await.unwrap();

        let viewer = || {
            RequireViewer(AuthUser {
                username: "viewer".to_string(),
                role: Role::Viewer,
                token_id: None,
                owner: None,
            })
        };
        let peer = std::net::SocketAddr::from(([198, 51, 100, 252], 12_345));

        let first = get_querylog(
            viewer(),
            State(ctx.clone()),
            MaybeConnectInfo(Some(peer)),
            HeaderMap::new(),
            Query(QueryLogQueryParams {
                limit: Some(1),
                ..Default::default()
            }),
        )
        .await
        .expect("first page");
        let cursor = first.0.next_cursor.expect("another page exists");

        let assert_400 = |error: QueryLogHandlerError, needle: &'static str| async move {
            let response = error.into_response();
            assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(
                body.contains(needle),
                "the 400 should mention '{needle}': {body}"
            );
        };

        // Flip a MAC-covered position byte without re-signing.
        let mut raw = BASE64_URL_SAFE_NO_PAD.decode(&cursor).unwrap();
        raw[1] ^= 0x01;
        let tampered = BASE64_URL_SAFE_NO_PAD.encode(raw);
        let Err(error) = get_querylog(
            viewer(),
            State(ctx.clone()),
            MaybeConnectInfo(Some(peer)),
            HeaderMap::new(),
            Query(QueryLogQueryParams {
                limit: Some(1),
                cursor: Some(tampered),
                ..Default::default()
            }),
        )
        .await
        else {
            panic!("a tampered cursor must be rejected");
        };
        assert_400(error, "signature").await;

        // A well-formed unkeyed v1 cursor must not be accepted either.
        let mut legacy = [0u8; 25];
        legacy[0] = 1;
        let legacy = BASE64_URL_SAFE_NO_PAD.encode(legacy);
        let Err(error) = get_querylog(
            viewer(),
            State(ctx.clone()),
            MaybeConnectInfo(Some(peer)),
            HeaderMap::new(),
            Query(QueryLogQueryParams {
                limit: Some(1),
                cursor: Some(legacy),
                ..Default::default()
            }),
        )
        .await
        else {
            panic!("a v1 cursor must be rejected");
        };
        assert_400(error, "version 1").await;

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_querylog_default_limit_is_fifty() {
        assert_eq!(DEFAULT_QUERYLOG_LIMIT, 50);
        assert_eq!(MAX_QUERYLOG_LIMIT, 500);
    }
}
