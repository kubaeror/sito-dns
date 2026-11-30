//! Settings page and save handler.

#[allow(clippy::wildcard_imports)]
use super::*;

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

pub async fn settings_page(State(ctx): State<ServerContext>, headers: HeaderMap) -> Response {
    let PageSession { user, csrf } = match PageSession::require(&ctx, &headers, Role::Viewer) {
        Ok(session) => session,
        Err(response) => return response,
    };

    let (cache_size_mb, min_ttl, dnssec_enabled, rate_limit) = {
        let cfg = ctx.config.load();
        (
            cfg.dns.cache.size_mb,
            cfg.dns.cache.min_ttl,
            cfg.dns.dnssec.validate,
            cfg.dns.rate_limit_per_ip,
        )
    };
    // On a replica slave every field on this page is shared, master-managed
    // policy. Render the form read-only instead of letting the POST bounce off
    // the slave middleware with a JSON 409.
    let (ha_replica, ha_master_url) = ha_read_only_context(&ctx);

    HtmlTemplate(SettingsTemplate {
        csrf_token: &csrf,
        is_authenticated: true,
        username: &user.username,
        user_role: &user.role.to_string(),
        active_tab: "settings",
        version: env!("CARGO_PKG_VERSION"),
        cache_size_mb,
        min_ttl,
        dnssec_enabled,
        rate_limit,
        ha_replica,
        ha_master_url,
    })
    .into_response()
}

#[derive(Deserialize)]
pub struct SaveSettingsForm {
    pub cache_size_mb: usize,
    pub min_ttl: u32,
    pub dnssec: Option<String>,
    pub rate_limit: u32,
}

pub async fn settings_save_handler(
    State(ctx): State<ServerContext>,
    Extension(hooks): Extension<ApplyHooks>,
    headers: HeaderMap,
    Form(form): Form<SaveSettingsForm>,
) -> Response {
    if let Err(response) = PageSession::require(&ctx, &headers, Role::Admin) {
        return response;
    }

    // Read the current config only after taking the apply lock so a concurrent
    // clients/filter write cannot be overwritten by a stale settings snapshot.
    let _apply_guard = ctx.lock_config_apply().await;
    let mut new_cfg = (**ctx.config.load()).clone();
    new_cfg.dns.cache.size_mb = form.cache_size_mb;
    new_cfg.dns.cache.min_ttl = form.min_ttl;
    new_cfg.dns.dnssec.validate = form.dnssec.is_some();
    new_cfg.dns.rate_limit_per_ip = form.rate_limit;

    // Same apply-then-persist pipeline as the REST API: the settings take
    // effect (and are validated) before the file is written, and a failed
    // write rolls the in-memory apply back. `[filtering]` is untouched, so
    // the already-loaded rules are reused instead of refetching blocklists.
    let filter_apply = filter_apply_for(&ctx.config.load(), &new_cfg);
    apply_or_error_page(
        &ctx,
        &new_cfg,
        filter_apply,
        hooks.as_dyn(),
        ApplyPageAction::status_only("Failed to apply settings", "/settings"),
    )
    .await
}
