//! Self-service account page: password, tokens, and TOTP.

#[allow(clippy::wildcard_imports)]
use super::*;

pub(crate) fn token_view_items(ctx: &ServerContext, user: &AuthUser) -> Vec<TokenViewItem> {
    let is_admin = user.role == Role::Admin;
    ctx.auth_mgr
        .list_tokens()
        .iter()
        .filter(|token| {
            token.owner.as_deref() == Some(user.username.as_str())
                || (is_admin && token.owner.is_none())
        })
        .map(|token| TokenViewItem {
            id: token.id.clone(),
            name: token.name.clone(),
            scope: token.scope.to_string(),
            owner: token
                .owner
                .clone()
                .unwrap_or_else(|| "(legacy / ownerless)".to_string()),
            created_at: format_token_timestamp(Some(token.created_at)),
            last_used: format_token_timestamp(token.last_used),
            expires_at: format_token_expiry_timestamp(token.expires_at),
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_account_page(
    ctx: &ServerContext,
    user: &AuthUser,
    csrf: &str,
    error_message: &str,
    notice_message: &str,
    new_token: Option<&crate::auth::token::CreateTokenResponse>,
    totp_setup: Option<TotpSetupView>,
    status: StatusCode,
) -> Response {
    let tokens = token_view_items(ctx, user);
    let totp_enabled = ctx.auth_mgr.totp_enabled(&user.username);
    let (token_value, token_name, token_scope) = match new_token {
        Some(token) => (
            Some(token.token.as_str()),
            token.name.as_str(),
            token.scope.to_string(),
        ),
        None => (None, "", String::new()),
    };
    let mut response = HtmlTemplate(AccountTemplate {
        csrf_token: csrf,
        is_authenticated: true,
        username: &user.username,
        user_role: user.role.as_str(),
        active_tab: "account",
        version: env!("CARGO_PKG_VERSION"),
        tokens,
        totp_enabled,
        totp_setup,
        can_create_operator_token: user.role >= Role::Operator,
        can_create_admin_token: user.role >= Role::Admin,
        token_default_ttl_days: ctx.auth_mgr.token_default_ttl_days(),
        token_max_ttl_days: ctx.auth_mgr.token_max_ttl_days(),
        error_message,
        notice_message,
        new_token: token_value,
        new_token_name: token_name,
        new_token_scope: &token_scope,
    })
    .into_response();
    *response.status_mut() = status;
    response
}

pub async fn account_page(State(ctx): State<ServerContext>, headers: HeaderMap) -> Response {
    let PageSession { user, csrf } = match PageSession::require(&ctx, &headers, Role::Viewer) {
        Ok(session) => session,
        Err(response) => return response,
    };
    render_account_page(&ctx, &user, &csrf, "", "", None, None, StatusCode::OK)
}

#[derive(Deserialize)]
pub struct AccountPasswordForm {
    pub current_password: String,
    /// Current TOTP or backup code; required when TOTP is enabled.
    #[serde(default)]
    pub code: Option<String>,
    pub new_password: String,
}

pub async fn account_password_handler(
    State(ctx): State<ServerContext>,
    crate::auth::MaybeConnectInfo(peer_addr): crate::auth::MaybeConnectInfo,
    headers: HeaderMap,
    Form(form): Form<AccountPasswordForm>,
) -> Response {
    let PageSession { user, csrf } = match PageSession::require(&ctx, &headers, Role::Viewer) {
        Ok(session) => session,
        Err(response) => return response,
    };

    if let Err(problem) = validate_password_policy(&form.new_password) {
        return account_problem_page(&ctx, &user, &csrf, problem);
    }
    if form.current_password.is_empty() {
        return account_problem_page(
            &ctx,
            &user,
            &csrf,
            ProblemDetails::bad_request("Current password is required"),
        );
    }
    // Same pre-Argon2 cap as login and reauth; keep the new-password policy
    // untouched (it already rejects values above the same length).
    if form.current_password.trim().len() > MAX_LOGIN_PASSWORD_BYTES {
        return account_problem_page(
            &ctx,
            &user,
            &csrf,
            ProblemDetails::bad_request(format!(
                "Current password must be at most {MAX_LOGIN_PASSWORD_BYTES} bytes"
            )),
        );
    }
    if let Some(code) = form.code.as_deref()
        && code.trim().len() > MAX_TOTP_CODE_BYTES
    {
        return account_problem_page(
            &ctx,
            &user,
            &csrf,
            ProblemDetails::bad_request(format!(
                "TOTP code must be at most {MAX_TOTP_CODE_BYTES} bytes"
            )),
        );
    }
    // Reuse the re-authentication flow so a stolen session cannot brute-force
    // the current password or second factor without hitting the shared login
    // lockout and IP throttle.
    if let Err(problem) = ui_reauth(
        &ctx,
        &user,
        &headers,
        peer_addr,
        Some(&form.current_password),
        form.code.as_deref(),
    )
    .await
    {
        return account_problem_page(&ctx, &user, &csrf, problem);
    }
    if let Err(err) = ctx
        .auth_mgr
        .update_user_password_checked(&user.username, &form.new_password)
        .await
    {
        let problem = match err {
            UserMutationError::NotFound => ProblemDetails::not_found("User account not found"),
            UserMutationError::LastAdmin => {
                ProblemDetails::bad_request("Cannot remove the last remaining admin account")
            }
            UserMutationError::Persistence(detail) => ProblemDetails::internal_error(format!(
                "Failed to persist the user store while changing the password: {detail}"
            )),
        };
        return account_problem_page(&ctx, &user, &csrf, problem);
    }
    tracing::info!(user = %user.username, "User changed their password from the web UI");
    // Password changes revoke every session for the account, including this
    // one, so send the browser back to the login page.
    Redirect::to("/login").into_response()
}

#[derive(Deserialize)]
pub struct CreateAccountTokenForm {
    pub name: String,
    pub scope: String,
    /// Caller's current password; required to mint an Admin-scoped token.
    #[serde(default)]
    pub reauth_password: Option<String>,
    /// Caller's TOTP or backup code when TOTP is enabled.
    #[serde(default)]
    pub reauth_code: Option<String>,
    /// Optional lifetime in days. Blank uses the configured default. `0` is a
    /// request for no expiry and is accepted only when no maximum is set.
    #[serde(default)]
    pub expires_in_days: Option<String>,
}

pub async fn account_token_create_handler(
    State(ctx): State<ServerContext>,
    crate::auth::MaybeConnectInfo(peer_addr): crate::auth::MaybeConnectInfo,
    headers: HeaderMap,
    Form(form): Form<CreateAccountTokenForm>,
) -> Response {
    let PageSession { user, csrf } = match PageSession::require(&ctx, &headers, Role::Viewer) {
        Ok(session) => session,
        Err(response) => return response,
    };

    let name = form.name.trim();
    if name.is_empty() {
        return account_problem_page(
            &ctx,
            &user,
            &csrf,
            ProblemDetails::bad_request("Token name is required"),
        );
    }
    if name.len() > 128 {
        return account_problem_page(
            &ctx,
            &user,
            &csrf,
            ProblemDetails::bad_request("Token name must be at most 128 characters"),
        );
    }
    let scope = match Role::from_str(form.scope.trim()) {
        Ok(scope) => scope,
        Err(e) => {
            return account_problem_page(
                &ctx,
                &user,
                &csrf,
                ProblemDetails::bad_request(format!("Invalid token scope: {e}")),
            );
        }
    };
    let expires_in_days = match form.expires_in_days.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => match raw.parse::<u64>() {
            Ok(days) => Some(days),
            Err(_) => {
                return account_problem_page(
                    &ctx,
                    &user,
                    &csrf,
                    ProblemDetails::bad_request(
                        "Token expiry must be a whole number of days (0 requests no expiry where allowed)",
                    ),
                );
            }
        },
    };
    // Tokens are owned per account, and a token must never outrank its owner.
    if scope > user.role {
        return account_problem_page(
            &ctx,
            &user,
            &csrf,
            ProblemDetails::forbidden("A token scope may not exceed your own role"),
        );
    }
    // An Admin-scoped token is the Admin credential in bearer form; a stolen
    // session must prove the account's own password (and second factor) first.
    if scope == Role::Admin
        && let Err(problem) = ui_reauth(
            &ctx,
            &user,
            &headers,
            peer_addr,
            form.reauth_password.as_deref(),
            form.reauth_code.as_deref(),
        )
        .await
    {
        return account_problem_page(&ctx, &user, &csrf, problem);
    }

    let (_meta, token) = match ctx
        .auth_mgr
        .create_token_with_expiry(name, scope, Some(&user.username), expires_in_days)
        .await
    {
        Ok(token) => token,
        Err(e) => {
            return account_problem_page(
                &ctx,
                &user,
                &csrf,
                ProblemDetails::bad_request(e.to_string()),
            );
        }
    };
    tracing::info!(user = %user.username, token = %token.id, "User created an API token from the web UI");
    // The plaintext token is shown only in this response and is never stored
    // or logged; reloading the page lists metadata only.
    render_account_page(
        &ctx,
        &user,
        &csrf,
        "",
        "",
        Some(&token),
        None,
        StatusCode::OK,
    )
}

#[derive(Deserialize)]
pub struct RevokeTokenForm {
    /// Caller's current password; every UI token revocation requires it.
    #[serde(default)]
    pub reauth_password: Option<String>,
    /// Caller's TOTP or backup code when TOTP is enabled.
    #[serde(default)]
    pub reauth_code: Option<String>,
}

pub async fn account_token_delete_handler(
    State(ctx): State<ServerContext>,
    crate::auth::MaybeConnectInfo(peer_addr): crate::auth::MaybeConnectInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<RevokeTokenForm>,
) -> Response {
    let PageSession { user, csrf } = match PageSession::require(&ctx, &headers, Role::Viewer) {
        Ok(session) => session,
        Err(response) => return response,
    };

    let Some(token) = ctx
        .auth_mgr
        .list_tokens()
        .into_iter()
        .find(|token| token.id == id)
    else {
        return account_problem_page(
            &ctx,
            &user,
            &csrf,
            ProblemDetails::not_found(format!("Token '{id}' not found")),
        );
    };
    // Only the owner may revoke a token. Admins additionally manage legacy
    // ownerless tokens created before ownership was tracked. Another user's
    // token ID must look indistinguishable from a missing token.
    let is_own = token.owner.as_deref() == Some(user.username.as_str());
    let is_admin_legacy = user.role == Role::Admin && token.owner.is_none();
    if !is_own && !is_admin_legacy {
        return account_problem_page(
            &ctx,
            &user,
            &csrf,
            ProblemDetails::not_found(format!("Token '{id}' not found")),
        );
    }

    // Revoking a credential is destructive: prove the caller's own credential
    // before deleting it. The ownership checks above stay first so a foreign
    // token ID is still indistinguishable from a missing one.
    if let Err(problem) = ui_reauth(
        &ctx,
        &user,
        &headers,
        peer_addr,
        form.reauth_password.as_deref(),
        form.reauth_code.as_deref(),
    )
    .await
    {
        return account_problem_page(&ctx, &user, &csrf, problem);
    }

    if !ctx.auth_mgr.delete_token(&id).await {
        return account_problem_page(
            &ctx,
            &user,
            &csrf,
            ProblemDetails::not_found(format!("Token '{id}' not found")),
        );
    }
    tracing::info!(user = %user.username, token = %id, "User revoked an API token from the web UI");
    Redirect::to("/account").into_response()
}

#[derive(Deserialize)]
pub struct AccountTotpSetupForm {
    pub password: String,
    #[serde(default)]
    pub code: Option<String>,
}

/// Re-authenticate and begin TOTP enrollment (self-service for every role).
pub async fn account_totp_setup_handler(
    State(ctx): State<ServerContext>,
    crate::auth::MaybeConnectInfo(peer_addr): crate::auth::MaybeConnectInfo,
    headers: HeaderMap,
    Form(form): Form<AccountTotpSetupForm>,
) -> Response {
    let PageSession { user, csrf } = match PageSession::require(&ctx, &headers, Role::Viewer) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let Some(session_id) = current_session_id(&ctx, &headers) else {
        return account_problem_page(
            &ctx,
            &user,
            &csrf,
            ProblemDetails::forbidden("TOTP enrollment requires an authenticated user session"),
        );
    };
    let client_ip = {
        let config = ctx.config.load();
        let trusted_proxies = config.get_web_config().trusted_proxies;
        resolve_client_ip(peer_addr, &headers, &trusted_proxies)
    };

    let ticket = match ctx
        .auth_mgr
        .reauth(
            &user.username,
            &form.password,
            form.code.as_deref(),
            &session_id,
            &client_ip,
        )
        .await
    {
        Ok(ticket) => ticket,
        Err(ReauthError::InvalidCredentials) => {
            return account_problem_page(
                &ctx,
                &user,
                &csrf,
                ProblemDetails::bad_request(
                    "Re-authentication failed: invalid password or second factor",
                ),
            );
        }
        Err(ReauthError::SecondFactorRequired) => {
            return account_problem_page(
                &ctx,
                &user,
                &csrf,
                ProblemDetails::bad_request(
                    "A current TOTP or backup code is required to replace 2FA",
                ),
            );
        }
        Err(ReauthError::RateLimited) => {
            return account_problem_page(
                &ctx,
                &user,
                &csrf,
                ProblemDetails::too_many_requests("Too many attempts. Please wait."),
            );
        }
        Err(ReauthError::LockedOut { remaining_seconds }) => {
            return account_problem_page(
                &ctx,
                &user,
                &csrf,
                ProblemDetails::too_many_requests(format!(
                    "Account locked out due to repeated failures. Try again in {remaining_seconds}s."
                )),
            );
        }
    };

    let Some(setup) = ctx.auth_mgr.begin_totp_enrollment(&user.username).await else {
        return account_problem_page(
            &ctx,
            &user,
            &csrf,
            ProblemDetails::internal_error("Failed to generate TOTP credentials"),
        );
    };
    let view = TotpSetupView {
        secret: setup.secret,
        otpauth_url: setup.otpauth_url,
        qr_code: setup.qr_code,
        backup_codes: setup.backup_codes,
        reauth_token: ticket.token,
    };
    render_account_page(&ctx, &user, &csrf, "", "", None, Some(view), StatusCode::OK)
}

#[derive(Deserialize)]
pub struct AccountTotpEnableForm {
    pub reauth_token: String,
    pub code: String,
}

/// Confirm a pending TOTP enrollment using a re-auth ticket.
pub async fn account_totp_enable_handler(
    State(ctx): State<ServerContext>,
    headers: HeaderMap,
    Form(form): Form<AccountTotpEnableForm>,
) -> Response {
    let PageSession { user, csrf } = match PageSession::require(&ctx, &headers, Role::Viewer) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let Some(session_id) = current_session_id(&ctx, &headers) else {
        return account_problem_page(
            &ctx,
            &user,
            &csrf,
            ProblemDetails::forbidden("TOTP enrollment requires an authenticated user session"),
        );
    };
    if !ctx
        .auth_mgr
        .take_reauth_token(&form.reauth_token, &user.username, &session_id)
    {
        return account_problem_page(
            &ctx,
            &user,
            &csrf,
            ProblemDetails::unauthorized(
                "Re-authentication is missing, expired, or already used. Start the enrollment again.",
            ),
        );
    }
    if let Err(err) = ctx
        .auth_mgr
        .try_confirm_totp_setup(&user.username, &form.code)
        .await
    {
        let problem = match err {
            TotpMutationError::NotFound => ProblemDetails::not_found("User account not found"),
            TotpMutationError::InvalidCode => {
                ProblemDetails::bad_request("Invalid TOTP verification code")
            }
            TotpMutationError::Persistence(detail) => ProblemDetails::internal_error(format!(
                "Failed to persist the user store while enabling TOTP: {detail}"
            )),
        };
        return account_problem_page(&ctx, &user, &csrf, problem);
    }
    tracing::info!(user = %user.username, "User enabled TOTP 2FA from the web UI");
    // Enabling TOTP revokes every session for the account by design.
    Redirect::to("/login").into_response()
}

#[derive(Deserialize)]
pub struct DisableAccountTotpForm {
    pub password: String,
    #[serde(default)]
    pub code: Option<String>,
}

pub async fn account_totp_disable_handler(
    State(ctx): State<ServerContext>,
    crate::auth::MaybeConnectInfo(peer_addr): crate::auth::MaybeConnectInfo,
    headers: HeaderMap,
    Form(form): Form<DisableAccountTotpForm>,
) -> Response {
    let PageSession { user, csrf } = match PageSession::require(&ctx, &headers, Role::Viewer) {
        Ok(session) => session,
        Err(response) => return response,
    };
    // Mirror the REST disable handler: a fresh re-authentication proves the
    // current password and, when TOTP is enabled, a current TOTP/backup code.
    // The shared lockout applies and the ticket is consumed at authorization.
    if let Err(problem) = ui_reauth(
        &ctx,
        &user,
        &headers,
        peer_addr,
        Some(&form.password),
        form.code.as_deref(),
    )
    .await
    {
        return account_problem_page(&ctx, &user, &csrf, problem);
    }

    if let Err(err) = ctx.auth_mgr.try_disable_totp(&user.username).await {
        let problem = match err {
            TotpMutationError::NotFound => ProblemDetails::not_found("User account not found"),
            TotpMutationError::InvalidCode => {
                ProblemDetails::bad_request("Invalid TOTP verification code")
            }
            TotpMutationError::Persistence(detail) => ProblemDetails::internal_error(format!(
                "Failed to persist the user store while disabling TOTP: {detail}"
            )),
        };
        return account_problem_page(&ctx, &user, &csrf, problem);
    }
    tracing::info!(user = %user.username, "User disabled TOTP 2FA from the web UI");
    // Disabling 2FA revokes every session for the account by design.
    Redirect::to("/login").into_response()
}
