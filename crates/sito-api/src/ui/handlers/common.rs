//! Shared UI helpers: formatting, session/CSRF, and error responses.

#[allow(clippy::wildcard_imports)]
use super::*;

pub fn format_duration(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let minutes = (secs % 3600) / 60;
    let seconds = secs % 60;
    if days > 0 {
        format!("{days}d {hours}h {minutes}m")
    } else if hours > 0 {
        format!("{hours}h {minutes}m {seconds}s")
    } else {
        format!("{minutes}m {seconds}s")
    }
}

pub fn qtype_to_str(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        28 => "AAAA",
        5 => "CNAME",
        65 => "HTTPS",
        16 => "TXT",
        12 => "PTR",
        15 => "MX",
        2 => "NS",
        6 => "SOA",
        257 => "CAA",
        _ => "OTHER",
    }
}

pub(crate) fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

pub fn get_session_user(ctx: &ServerContext, headers: &HeaderMap) -> Option<AuthUser> {
    if let Some(cookie_hdr) = headers.get("cookie")
        && let Ok(cookie_str) = cookie_hdr.to_str()
        && let Some(session_id) = extract_session_cookie(cookie_str)
        && let Some(session) = ctx.auth_mgr.validate_session(&session_id)
    {
        return Some(AuthUser {
            username: session.username,
            role: session.role,
            token_id: None,
            owner: None,
        });
    }
    None
}

/// Returns the CSRF token bound to the caller's session (empty when not
/// authenticated) for embedding in Askama forms.
pub fn get_csrf_token(ctx: &ServerContext, headers: &HeaderMap) -> String {
    headers
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(extract_session_cookie)
        .and_then(|id| ctx.auth_mgr.validate_session(&id))
        .map(|session| session.csrf_token)
        .unwrap_or_default()
}

/// Appends a `Set-Cookie` header without clobbering an existing one.
pub(crate) fn append_cookie(response: &mut Response, value: &str) {
    if let Ok(cookie_val) = value.parse() {
        response.headers_mut().append(SET_COOKIE, cookie_val);
    }
}

pub(crate) fn error_response(status: StatusCode, message: &str) -> Response {
    (status, message.to_string()).into_response()
}

/// Shared read-only HA context for page templates.
///
/// Returns `(ha_replica, master_url)`, where `ha_replica` is true only on a
/// configured replica slave that has not been promoted to effective master.
/// Pages use this to render master-managed controls read-only; the slave
/// middleware and the handlers' RBAC/CSRF checks remain defense in depth.
pub(crate) fn ha_read_only_context(ctx: &ServerContext) -> (bool, String) {
    let ha_replica =
        ctx.config.load().server.role == "slave" && !ctx.ha_write_gate.is_effective_master();
    let ha_master_url = if ha_replica {
        ctx.resolve_master_url()
    } else {
        String::new()
    };
    (ha_replica, ha_master_url)
}

// ---------------------------------------------------------------------------

/// The UI renders the same status DTO as `GET /api/v2/status`.
pub(crate) use crate::handlers::status::status_response;

/// Authenticated page session: the caller, its role, and the CSRF token bound
/// to the same cookie session.
///
/// `require` is the single owner of the historical UI contract: a missing or
/// invalid session is a 303 redirect to `/login`, and a role below `min_role`
/// is a bare 403. CSRF submission validation stays in the router middleware.
#[derive(Debug)]
pub(crate) struct PageSession {
    pub(crate) user: AuthUser,
    pub(crate) csrf: String,
}

impl PageSession {
    #[allow(clippy::result_large_err)] // the error is the handler's response, returned as-is
    pub(crate) fn require(
        ctx: &ServerContext,
        headers: &HeaderMap,
        min_role: Role,
    ) -> Result<Self, Response> {
        let Some(user) = get_session_user(ctx, headers) else {
            return Err(Redirect::to("/login").into_response());
        };
        if user.role < min_role {
            return Err(StatusCode::FORBIDDEN.into_response());
        }
        Ok(Self {
            csrf: get_csrf_token(ctx, headers),
            user,
        })
    }
}

/// One UI apply-and-redirect action: the tracing label, the client-facing
/// error prefix (`None` keeps the bare status, as the settings form does), and
/// the success redirect target.
pub(crate) struct ApplyPageAction<'a> {
    pub(crate) log_prefix: &'a str,
    pub(crate) error_prefix: Option<&'a str>,
    pub(crate) redirect_to: &'a str,
}

impl<'a> ApplyPageAction<'a> {
    pub(crate) const fn error(
        log_prefix: &'a str,
        error_prefix: &'a str,
        redirect_to: &'a str,
    ) -> Self {
        Self {
            log_prefix,
            error_prefix: Some(error_prefix),
            redirect_to,
        }
    }

    pub(crate) const fn status_only(log_prefix: &'a str, redirect_to: &'a str) -> Self {
        Self {
            log_prefix,
            error_prefix: None,
            redirect_to,
        }
    }
}

/// Applies and persists a UI configuration edit, mapping a rejected apply to
/// the page error contract and a success to the page redirect.
///
/// The caller still owns the apply lock and the candidate snapshot, exactly as
/// before; this only removes the repeated status/body/redirect mapping.
pub(crate) async fn apply_or_error_page(
    ctx: &ServerContext,
    candidate: &Config,
    filter_apply: FilterApply,
    hooks: Option<&dyn crate::config_apply::ConfigApplyHooks>,
    action: ApplyPageAction<'_>,
) -> Response {
    if let Err(e) = apply_and_persist_config_locked(ctx, candidate, filter_apply, hooks).await {
        tracing::error!("{}: {e:?}", action.log_prefix);
        let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return match action.error_prefix {
            Some(prefix) => error_response(status, &format!("{prefix}: {}", e.detail)),
            None => status.into_response(),
        };
    }
    Redirect::to(action.redirect_to).into_response()
}

pub(crate) fn load_clients_config(ctx: &ServerContext) -> sito_clients::ClientsConfig {
    ctx.config
        .load()
        .clients
        .as_ref()
        .and_then(|v| v.clone().try_into().ok())
        .unwrap_or_default()
}

pub(crate) fn percent_encode_path_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

pub(crate) fn format_token_timestamp(ts: Option<i64>) -> String {
    ts.and_then(chrono::DateTime::from_timestamp_millis)
        .map_or_else(
            || "—".to_string(),
            |dt| dt.format("%Y-%m-%d %H:%M UTC").to_string(),
        )
}

/// `expires_at` is persisted as Unix seconds (unlike millisecond audit
/// timestamps), so format it through the seconds constructor.
pub(crate) fn format_token_expiry_timestamp(ts: Option<i64>) -> String {
    ts.and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
        .map_or_else(
            || "—".to_string(),
            |dt| dt.format("%Y-%m-%d %H:%M UTC").to_string(),
        )
}

/// Session id backing the request cookie, validated against the manager.
pub(crate) fn current_session_id(ctx: &ServerContext, headers: &HeaderMap) -> Option<String> {
    headers
        .get("cookie")
        .and_then(|value| value.to_str().ok())
        .and_then(extract_session_cookie)
        .filter(|session_id| ctx.auth_mgr.validate_session(session_id).is_some())
}

/// Maps a failed re-authentication onto the UI error contract.
pub(crate) fn reauth_problem(err: ReauthError) -> ProblemDetails {
    match err {
        ReauthError::InvalidCredentials => ProblemDetails::bad_request(
            "Re-authentication failed: invalid password or second factor",
        ),
        ReauthError::SecondFactorRequired => ProblemDetails::bad_request(
            "A current TOTP or backup code is required to re-authenticate",
        ),
        ReauthError::RateLimited => {
            ProblemDetails::too_many_requests("Too many attempts. Please wait.")
        }
        ReauthError::LockedOut { remaining_seconds } => ProblemDetails::too_many_requests(format!(
            "Account locked out due to repeated failures. Try again in {remaining_seconds}s."
        )),
    }
}

/// Runs the existing re-authentication flow for a UI form that collected the
/// caller's current password (and TOTP code when enabled).
///
/// The issued ticket is consumed immediately at the authorization point: a
/// failed following mutation still leaves it consumed (fail-closed), and the
/// caller must prove the credential again.
pub(crate) async fn ui_reauth(
    ctx: &ServerContext,
    user: &AuthUser,
    headers: &HeaderMap,
    peer_addr: Option<std::net::SocketAddr>,
    password: Option<&str>,
    code: Option<&str>,
) -> Result<(), ProblemDetails> {
    let session_id = current_session_id(ctx, headers).ok_or_else(|| {
        ProblemDetails::forbidden("Re-authentication requires an authenticated user session")
    })?;
    let password = password
        .map(str::trim)
        .filter(|password| !password.is_empty())
        .ok_or_else(|| {
            ProblemDetails::bad_request("Current password is required to re-authenticate")
        })?;
    if let Some(code) = code
        && code.trim().len() > MAX_TOTP_CODE_BYTES
    {
        return Err(ProblemDetails::bad_request(format!(
            "TOTP code must be at most {MAX_TOTP_CODE_BYTES} bytes"
        )));
    }
    let client_ip = {
        let config = ctx.config.load();
        let trusted_proxies = &config.get_web_config().trusted_proxies;
        resolve_client_ip(peer_addr, headers, trusted_proxies)
    };
    let ticket = ctx
        .auth_mgr
        .reauth(&user.username, password, code, &session_id, &client_ip)
        .await
        .map_err(reauth_problem)?;
    if !ctx
        .auth_mgr
        .take_reauth_token(&ticket.token, &user.username, &session_id)
    {
        return Err(ProblemDetails::internal_error(
            "Re-authentication ticket could not be retired",
        ));
    }
    Ok(())
}
