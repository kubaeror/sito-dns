//! Upstream page, add, and connectivity test handlers.

#[allow(clippy::wildcard_imports)]
use super::*;

// ---------------------------------------------------------------------------
// Upstreams
// ---------------------------------------------------------------------------

pub async fn upstreams_page(State(ctx): State<ServerContext>, headers: HeaderMap) -> Response {
    let Some(user) = get_session_user(&ctx, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let csrf = get_csrf_token(&ctx, &headers);
    let (ha_replica, ha_master_url) = ha_read_only_context(&ctx);

    let upstreams = get_upstreams_list(&ctx).await;
    let per_domain = per_domain_view_items(&ctx.config.load());

    HtmlTemplate(UpstreamsTemplate {
        csrf_token: &csrf,
        is_authenticated: true,
        username: &user.username,
        user_role: &user.role.to_string(),
        active_tab: "upstreams",
        version: env!("CARGO_PKG_VERSION"),
        ha_replica,
        ha_master_url,
        max_upstream_weight: sito_core::config::MAX_UPSTREAM_WEIGHT,
        upstreams,
        per_domain,
    })
    .into_response()
}

/// Renders the configured per-domain rules with effective (default-expanded)
/// weights so an unweighted rule still shows what the resolver will use.
fn per_domain_view_items(cfg: &Config) -> Vec<PerDomainUpstreamViewItem> {
    cfg.upstream
        .per_domain
        .iter()
        .enumerate()
        .map(|(index, rule)| PerDomainUpstreamViewItem {
            index,
            domains: rule.domains.join(", "),
            servers: rule.servers.join(", "),
            weights: rule
                .effective_weights()
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        })
        .collect()
}

/// Splits a comma-separated form field, dropping empty entries.
fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Parses the optional comma-separated weight field.
///
/// An empty field means "use the default weight for every server". Values are
/// bounded by [`validate_submitted_weight`]; alignment with the server list is
/// enforced by the shared core validator so both UI and API report the same
/// field-addressed error.
fn parse_weight_list(value: &str) -> Result<Vec<u32>, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    // Split positionally and reject empty entries: filtering them out would
    // silently shift later weights onto the wrong servers.
    let entries: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    let mut weights = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        if entry.is_empty() {
            return Err(format!(
                "Weight #{} is empty; provide one weight per server or leave the field blank",
                index + 1
            ));
        }
        let weight = entry.parse::<u32>().map_err(|_| {
            format!(
                "Weight #{} ('{}') is not a whole number between 1 and {}",
                index + 1,
                entry,
                sito_core::config::MAX_UPSTREAM_WEIGHT
            )
        })?;
        validate_submitted_weight(weight)?;
        weights.push(weight);
    }
    Ok(weights)
}

/// Compares the weights echoed by an edit/delete form with the rule's effective
/// weights, detecting a weight-only concurrent edit.
fn form_weights_match(
    original_weights: &str,
    existing: &sito_core::config::PerDomainUpstream,
) -> bool {
    parse_weight_list(original_weights).is_ok_and(|weights| weights == existing.effective_weights())
}

/// Drops an all-default list so the persisted document stays minimal, matching
/// the global weight editor and the serializer's `skip_serializing_if`.
fn normalize_weights(weights: &mut Vec<u32>) {
    if !weights.is_empty()
        && weights
            .iter()
            .all(|weight| *weight == sito_core::config::DEFAULT_UPSTREAM_WEIGHT)
    {
        weights.clear();
    }
}

fn parse_per_domain_rule(
    domains: &str,
    servers: &str,
    weights: &str,
) -> Result<sito_core::config::PerDomainUpstream, String> {
    let domains = split_list(domains);
    if domains.is_empty() {
        return Err("At least one domain suffix is required".to_string());
    }
    let servers = split_list(servers);
    if servers.is_empty() {
        return Err("At least one upstream server is required".to_string());
    }
    let mut weights = parse_weight_list(weights)?;
    normalize_weights(&mut weights);
    Ok(sito_core::config::PerDomainUpstream {
        domains,
        servers,
        weights,
    })
}

const fn default_upstream_weight() -> u32 {
    sito_core::config::DEFAULT_UPSTREAM_WEIGHT
}

/// Validates a submitted weight against the same bounds as the config schema.
///
/// Returns the operator-facing message on failure; callers map it to a 400.
fn validate_submitted_weight(weight: u32) -> Result<(), String> {
    if weight == 0 {
        return Err(
            "Weight must be between 1 and 100; 0 would silently disable the upstream. Remove the server instead."
                .to_string(),
        );
    }
    if weight > sito_core::config::MAX_UPSTREAM_WEIGHT {
        return Err(format!(
            "Weight must be between 1 and {}",
            sito_core::config::MAX_UPSTREAM_WEIGHT
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct AddUpstreamForm {
    pub address: String,
    /// Optional so older forms keep working; the default is weight 1.
    #[serde(default = "default_upstream_weight")]
    pub weight: u32,
}

pub async fn upstreams_add_handler(
    State(ctx): State<ServerContext>,
    Extension(hooks): Extension<ApplyHooks>,
    headers: HeaderMap,
    Form(form): Form<AddUpstreamForm>,
) -> Response {
    let Some(user) = get_session_user(&ctx, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if user.role < Role::Operator {
        return StatusCode::FORBIDDEN.into_response();
    }

    let clean = form.address.trim().to_string();
    if clean.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "Upstream address is required");
    }
    if let Err(message) = validate_submitted_weight(form.weight) {
        return error_response(StatusCode::BAD_REQUEST, &message);
    }

    let _apply_guard = ctx.lock_config_apply().await;
    let mut new_cfg = (**ctx.config.load()).clone();
    if new_cfg.upstream.servers.contains(&clean) {
        return error_response(StatusCode::CONFLICT, "Upstream is already configured");
    }
    let previous_len = new_cfg.upstream.servers.len();
    // Keep the on-disk document weight-less until the operator sets a
    // non-default weight for at least one server.
    if !new_cfg.upstream.weights.is_empty() {
        if new_cfg.upstream.weights.len() != previous_len {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Stored upstream weights are not aligned with the server list",
            );
        }
        new_cfg.upstream.weights.push(form.weight);
    } else if form.weight != sito_core::config::DEFAULT_UPSTREAM_WEIGHT {
        new_cfg.upstream.weights = vec![sito_core::config::DEFAULT_UPSTREAM_WEIGHT; previous_len];
        new_cfg.upstream.weights.push(form.weight);
    }
    new_cfg.upstream.servers.push(clean);
    if let Err(e) =
        apply_and_persist_config_locked(&ctx, &new_cfg, FilterApply::Deferred, hooks.as_dyn()).await
    {
        tracing::error!("Failed to apply upstream configuration: {e:?}");
        return error_response(
            StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            &format!("Failed to apply upstream configuration: {}", e.detail),
        );
    }

    Redirect::to("/upstreams").into_response()
}

#[derive(Deserialize)]
pub struct UpdateUpstreamWeightForm {
    /// Index into `upstream.servers`. Index-addressed so duplicate server
    /// strings (validated as separate entries) can be edited independently.
    pub index: usize,
    /// Echoed by the form to detect a stale page after a concurrent edit.
    pub address: String,
    pub weight: u32,
}

/// Updates one upstream's load-balancing weight through the normal
/// validate/apply/persist pipeline.
pub async fn upstreams_weight_handler(
    State(ctx): State<ServerContext>,
    Extension(hooks): Extension<ApplyHooks>,
    headers: HeaderMap,
    Form(form): Form<UpdateUpstreamWeightForm>,
) -> Response {
    let Some(user) = get_session_user(&ctx, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if user.role < Role::Operator {
        return StatusCode::FORBIDDEN.into_response();
    }

    let address = form.address.trim();
    if address.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "Upstream address is required");
    }
    if let Err(message) = validate_submitted_weight(form.weight) {
        return error_response(StatusCode::BAD_REQUEST, &message);
    }

    let _apply_guard = ctx.lock_config_apply().await;
    let mut new_cfg = (**ctx.config.load()).clone();
    let Some(server) = new_cfg.upstream.servers.get(form.index) else {
        return error_response(StatusCode::NOT_FOUND, "Upstream is not configured");
    };
    if server != address {
        return error_response(
            StatusCode::CONFLICT,
            "Upstream list changed since this form was loaded; reload and retry",
        );
    }
    let index = form.index;

    if new_cfg.upstream.weights.is_empty() {
        if form.weight == sito_core::config::DEFAULT_UPSTREAM_WEIGHT {
            // Already at the implicit default: do not rewrite the document.
            return Redirect::to("/upstreams").into_response();
        }
        new_cfg.upstream.weights =
            vec![sito_core::config::DEFAULT_UPSTREAM_WEIGHT; new_cfg.upstream.servers.len()];
        new_cfg.upstream.weights[index] = form.weight;
    } else {
        if new_cfg.upstream.weights.len() != new_cfg.upstream.servers.len() {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Stored upstream weights are not aligned with the server list",
            );
        }
        new_cfg.upstream.weights[index] = form.weight;
        // Drop an all-default list so it stays omitted from the document.
        if new_cfg
            .upstream
            .weights
            .iter()
            .all(|weight| *weight == sito_core::config::DEFAULT_UPSTREAM_WEIGHT)
        {
            new_cfg.upstream.weights.clear();
        }
    }

    if let Err(e) =
        apply_and_persist_config_locked(&ctx, &new_cfg, FilterApply::Deferred, hooks.as_dyn()).await
    {
        tracing::error!("Failed to apply upstream weight: {e:?}");
        return error_response(
            StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            &format!("Failed to apply upstream weight: {}", e.detail),
        );
    }

    Redirect::to("/upstreams").into_response()
}

#[derive(Deserialize)]
pub struct AddPerDomainUpstreamForm {
    pub domains: String,
    pub servers: String,
    /// Optional comma-separated weights; blank means the default (1).
    #[serde(default)]
    pub weights: String,
}

/// Adds one per-domain routing rule through the shared apply pipeline.
pub async fn upstreams_per_domain_add_handler(
    State(ctx): State<ServerContext>,
    Extension(hooks): Extension<ApplyHooks>,
    headers: HeaderMap,
    Form(form): Form<AddPerDomainUpstreamForm>,
) -> Response {
    let Some(user) = get_session_user(&ctx, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if user.role < Role::Operator {
        return StatusCode::FORBIDDEN.into_response();
    }

    let rule = match parse_per_domain_rule(&form.domains, &form.servers, &form.weights) {
        Ok(rule) => rule,
        Err(message) => return error_response(StatusCode::BAD_REQUEST, &message),
    };

    let _apply_guard = ctx.lock_config_apply().await;
    let mut new_cfg = (**ctx.config.load()).clone();
    new_cfg.upstream.per_domain.push(rule);
    if let Err(e) =
        apply_and_persist_config_locked(&ctx, &new_cfg, FilterApply::Deferred, hooks.as_dyn()).await
    {
        tracing::error!("Failed to apply per-domain upstream rule: {e:?}");
        return error_response(
            StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            &format!("Failed to apply per-domain upstream rule: {}", e.detail),
        );
    }

    Redirect::to("/upstreams").into_response()
}

#[derive(Deserialize)]
pub struct UpdatePerDomainUpstreamForm {
    /// Index into `upstream.per_domain`.
    pub index: usize,
    /// Echoed by the form to detect a stale page after a concurrent edit.
    pub original_domains: String,
    pub original_servers: String,
    /// Effective weights echoed by the form; a weight-only edit changes this.
    /// Defaulted so a page loaded before this field existed is a safe 409
    /// (an empty value never matches the non-empty effective list) instead of
    /// an extractor 422.
    #[serde(default)]
    pub original_weights: String,
    pub domains: String,
    pub servers: String,
    /// Optional comma-separated weights; blank means the default (1).
    #[serde(default)]
    pub weights: String,
}

/// Replaces one per-domain routing rule.
pub async fn upstreams_per_domain_update_handler(
    State(ctx): State<ServerContext>,
    Extension(hooks): Extension<ApplyHooks>,
    headers: HeaderMap,
    Form(form): Form<UpdatePerDomainUpstreamForm>,
) -> Response {
    let Some(user) = get_session_user(&ctx, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if user.role < Role::Operator {
        return StatusCode::FORBIDDEN.into_response();
    }

    let rule = match parse_per_domain_rule(&form.domains, &form.servers, &form.weights) {
        Ok(rule) => rule,
        Err(message) => return error_response(StatusCode::BAD_REQUEST, &message),
    };

    let _apply_guard = ctx.lock_config_apply().await;
    let mut new_cfg = (**ctx.config.load()).clone();
    let Some(existing) = new_cfg.upstream.per_domain.get(form.index) else {
        return error_response(StatusCode::NOT_FOUND, "Per-domain rule is not configured");
    };
    if split_list(&form.original_domains) != existing.domains
        || split_list(&form.original_servers) != existing.servers
        || !form_weights_match(&form.original_weights, existing)
    {
        return error_response(
            StatusCode::CONFLICT,
            "Per-domain rules changed since this form was loaded; reload and retry",
        );
    }
    new_cfg.upstream.per_domain[form.index] = rule;

    if let Err(e) =
        apply_and_persist_config_locked(&ctx, &new_cfg, FilterApply::Deferred, hooks.as_dyn()).await
    {
        tracing::error!("Failed to apply per-domain upstream rule: {e:?}");
        return error_response(
            StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            &format!("Failed to apply per-domain upstream rule: {}", e.detail),
        );
    }

    Redirect::to("/upstreams").into_response()
}

#[derive(Deserialize)]
pub struct DeletePerDomainUpstreamForm {
    /// Index into `upstream.per_domain`.
    pub index: usize,
    /// Echoed by the form to detect a stale page after a concurrent edit.
    pub original_domains: String,
    pub original_servers: String,
    /// Effective weights echoed by the form; a weight-only edit changes this.
    /// Defaulted so a page loaded before this field existed is a safe 409
    /// instead of an extractor 422.
    #[serde(default)]
    pub original_weights: String,
}

/// Deletes one per-domain routing rule.
pub async fn upstreams_per_domain_delete_handler(
    State(ctx): State<ServerContext>,
    Extension(hooks): Extension<ApplyHooks>,
    headers: HeaderMap,
    Form(form): Form<DeletePerDomainUpstreamForm>,
) -> Response {
    let Some(user) = get_session_user(&ctx, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if user.role < Role::Operator {
        return StatusCode::FORBIDDEN.into_response();
    }

    let _apply_guard = ctx.lock_config_apply().await;
    let mut new_cfg = (**ctx.config.load()).clone();
    let Some(existing) = new_cfg.upstream.per_domain.get(form.index) else {
        return error_response(StatusCode::NOT_FOUND, "Per-domain rule is not configured");
    };
    if split_list(&form.original_domains) != existing.domains
        || split_list(&form.original_servers) != existing.servers
        || !form_weights_match(&form.original_weights, existing)
    {
        return error_response(
            StatusCode::CONFLICT,
            "Per-domain rules changed since this form was loaded; reload and retry",
        );
    }
    new_cfg.upstream.per_domain.remove(form.index);

    if let Err(e) =
        apply_and_persist_config_locked(&ctx, &new_cfg, FilterApply::Deferred, hooks.as_dyn()).await
    {
        tracing::error!("Failed to apply per-domain upstream rule deletion: {e:?}");
        return error_response(
            StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            &format!(
                "Failed to apply per-domain upstream rule deletion: {}",
                e.detail
            ),
        );
    }

    Redirect::to("/upstreams").into_response()
}

#[derive(Deserialize)]
pub struct TestUpstreamForm {
    pub address: String,
    /// Accepted for first-boot setup requests (the wizard embeds it as a
    /// hidden form field in addition to the `X-Setup-Token` header).
    #[serde(default)]
    pub setup_token: Option<String>,
}

pub async fn upstreams_test_handler(
    State(ctx): State<ServerContext>,
    crate::auth::MaybeConnectInfo(peer_addr): crate::auth::MaybeConnectInfo,
    headers: HeaderMap,
    Form(form): Form<TestUpstreamForm>,
) -> Response {
    // Authenticated sessions must have at least the Operator role, mirroring
    // the REST probe endpoint. The first-boot path (setup token) stays
    // available for the wizard.
    if let Some(user) = get_session_user(&ctx, &headers) {
        if user.role < Role::Operator {
            return StatusCode::FORBIDDEN.into_response();
        }
        let probe_domain = ctx.config.load().upstream.probe_domain.clone();
        return run_upstream_probe(clean_address(&form.address), &probe_domain).await;
    }

    let config = ctx.config.load();
    let trusted_proxies = config.get_web_config().trusted_proxies.clone();
    let probe_domain = config.upstream.probe_domain.clone();
    drop(config);
    let client_ip = resolve_client_ip(peer_addr, &headers, &trusted_proxies);

    if ctx.auth_mgr.setup_token_required() {
        let candidate = headers
            .get(crate::router::SETUP_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .or(form.setup_token.as_deref().map(str::trim));
        match ctx.auth_mgr.validate_setup_token(candidate, &client_ip) {
            crate::auth::SetupTokenStatus::Valid => {}
            crate::auth::SetupTokenStatus::RateLimited => {
                return error_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many invalid setup token attempts. Try again later.",
                );
            }
            _ => {
                return error_response(
                    StatusCode::FORBIDDEN,
                    "First-boot setup token required (see server logs).",
                );
            }
        }
    } else if !ctx.is_setup_pending() && !ctx.auth_mgr.is_first_run() {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    run_upstream_probe(clean_address(&form.address), &probe_domain).await
}

pub(crate) fn clean_address(address: &str) -> &str {
    address.trim()
}

pub(crate) async fn run_upstream_probe(clean: &str, probe_domain: &str) -> Response {
    if clean.is_empty() {
        return axum::response::Html(
            "<div class='badge badge-danger' style='font-size:0.9rem; padding: 6px 12px;'>Invalid upstream address</div>",
        )
        .into_response();
    }

    let result = tokio::time::timeout(
        crate::probe::PROBE_TIMEOUT,
        probe_upstream_target(clean, probe_domain),
    )
    .await;
    match result {
        Ok(Ok(elapsed)) => axum::response::Html(format!(
            "<div class='badge badge-success' style='font-size:0.9rem; padding: 6px 12px;'>Resolver {} is reachable (RTT: {:.1} ms)</div>",
            escape_html(clean),
            elapsed
        ))
        .into_response(),
        Ok(Err(e)) => axum::response::Html(format!(
            "<div class='badge badge-danger' style='font-size:0.9rem; padding: 6px 12px;'>Resolver {} error: {}</div>",
            escape_html(clean),
            escape_html(&e)
        ))
        .into_response(),
        Err(_) => axum::response::Html(format!(
            "<div class='badge badge-danger' style='font-size:0.9rem; padding: 6px 12px;'>Resolver {} error: probe timed out</div>",
            escape_html(clean)
        ))
        .into_response(),
    }
}
