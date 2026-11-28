//! Client identification registry and effective policy resolution.
//!
//! Evaluates the identification chain:
//! 1. Shared-secret ClientID from DoH path or DoT/DoQ SNI subdomain
//! 2. Static IP / CIDR (longest-prefix match)
//! 3. Local MAC address
//! 4. RouterOS DHCP lease table (hostname/comment matching is opt-in)
//! 5. Fallback to "default" / unknown client
//!
//! Steps 1 and 4 never trust values a client can choose for itself unless the
//! operator has explicitly enabled them: display `name`s, DoH path segments
//! and DHCP hostnames are not credentials.

use chrono::{DateTime, FixedOffset, TimeDelta, Utc};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use sito_core::client::{ClientContext, ClientId, IdentitySource};
use sito_core::net::IpNetwork;

use crate::acl::AclIndex;
use crate::config::{ClientEntryConfig, ClientsConfig};
use crate::mac::{MacResolver, normalize_mac_id};
use crate::policy::EffectivePolicy;
use crate::safe_search::YouTubeSafeSearchMode;
use crate::timezone::ClientTimeZone;

/// Upper bound on the discovered-but-unconfigured client list.
pub const MAX_UNIDENTIFIED_CLIENTS: usize = 1024;

/// Discovered clients older than this are dropped on the next insert or read.
pub const UNIDENTIFIED_CLIENT_TTL_HOURS: u64 = 24;

const UNIDENTIFIED_CLIENT_TTL: TimeDelta =
    TimeDelta::hours(UNIDENTIFIED_CLIENT_TTL_HOURS.cast_signed());

/// Information on a discovered client not explicitly configured in `clients.entries`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnidentifiedClient {
    pub ip: IpAddr,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub comment: Option<String>,
    /// Instant the client was last seen (UTC).
    pub last_seen: DateTime<Utc>,
}

/// RouterOS DHCP lease entry for matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterOsLease {
    pub mac: String,
    pub ip: Option<IpAddr>,
    pub hostname: Option<String>,
    pub comment: Option<String>,
    /// True only when the lease came from an `https://` URL with certificate
    /// verification enabled (`allow_invalid_certs = false`).
    ///
    /// D10/D15: a lease from a plaintext `http://` RouterOS API, or from an
    /// API with TLS verification disabled, is unverified: identity matching
    /// ignores it and the 2.0 admin UI/API does not expose it. It must never
    /// grant a client entry's group, trusted flag, or MAC identity, because
    /// any host on the path could forge it.
    pub verified: bool,
}

/// Precomputed lookup tables for the static parts of the identification chain.
///
/// Built once per registry snapshot so per-query identification does not parse
/// every configured `id` on each request.
#[derive(Debug, Default)]
struct ClientIndex {
    /// Exact IP address -> entry position.
    exact_ips: HashMap<IpAddr, usize>,
    /// CIDR blocks -> entry position, in configuration order.
    subnets: Vec<(IpNetwork, usize)>,
    /// Normalized MAC -> entry position (explicit MAC format only).
    macs: HashMap<String, usize>,
    /// Shared client-id secret -> entry position.
    secrets: HashMap<String, usize>,
}

/// Registry managing clients, groups, and identification resolution.
#[derive(Clone)]
pub struct ClientRegistry {
    config: ClientsConfig,
    index: Arc<ClientIndex>,
    /// Compiled source ACL (ADR-0011), independent of identity resolution.
    acl: Arc<AclIndex>,
    mac_resolver: MacResolver,
    timezone: ClientTimeZone,
    routeros_leases: Arc<RwLock<Vec<RouterOsLease>>>,
    unidentified_clients: Arc<RwLock<HashMap<IpAddr, UnidentifiedClient>>>,
}

impl ClientRegistry {
    /// Create a new client registry from configuration.
    pub fn new(config: ClientsConfig) -> Self {
        Self::with_routeros_leases(config, Arc::new(RwLock::new(Vec::new())))
    }

    /// Creates a registry that shares an existing RouterOS lease store.
    ///
    /// Hot reloads replace the whole registry; carrying the store over keeps
    /// the running lease-sync task visible to every registry generation.
    #[must_use]
    pub fn with_routeros_leases(
        config: ClientsConfig,
        routeros_leases: Arc<RwLock<Vec<RouterOsLease>>>,
    ) -> Self {
        Self::with_stores(
            config,
            routeros_leases,
            Arc::new(RwLock::new(HashMap::new())),
        )
    }

    /// Creates a registry that shares existing RouterOS lease and discovered
    /// client stores.
    ///
    /// Hot reloads replace the whole registry; carrying the discovered client
    /// map over keeps the administrative discovery list available across
    /// config saves and application reloads.
    #[must_use]
    pub fn with_stores(
        config: ClientsConfig,
        routeros_leases: Arc<RwLock<Vec<RouterOsLease>>>,
        unidentified_clients: Arc<RwLock<HashMap<IpAddr, UnidentifiedClient>>>,
    ) -> Self {
        let index = Arc::new(build_client_index(&config));
        // The ACL is compiled once per registry snapshot. A hand-built
        // registry with an invalid ACL fails closed instead of silently
        // admitting; every server path validates configuration before here.
        let acl = Arc::new(AclIndex::compile(&config).unwrap_or_else(|error| {
            tracing::error!(
                %error,
                "Invalid [clients.acl] configuration; DNS client ACL fails closed"
            );
            AclIndex::deny_all()
        }));
        for warning in acl.warnings() {
            tracing::warn!(warning = %warning, "DNS client ACL");
        }
        let mac_resolver = MacResolver::new();
        // ARP resolution is only needed when an entry declares a MAC identity
        // or the operator opted into `clients.trust_arp`; otherwise the query
        // path must not touch the ARP snapshot at all.
        if !index.macs.is_empty() || config.trust_arp {
            mac_resolver.start_background_refresh();
        }
        let timezone = config.timezone;
        Self {
            config,
            index,
            acl,
            mac_resolver,
            timezone,
            routeros_leases,
            unidentified_clients,
        }
    }

    /// Returns the shared RouterOS lease store of this registry.
    ///
    /// Pass the result to [`ClientRegistry::with_routeros_leases`] when
    /// replacing the registry so leases survive the reload.
    #[must_use]
    pub fn routeros_leases_store(&self) -> Arc<RwLock<Vec<RouterOsLease>>> {
        Arc::clone(&self.routeros_leases)
    }

    /// Returns the shared discovered-client store of this registry.
    ///
    /// Pass the result to [`ClientRegistry::with_stores`] when replacing the
    /// registry so unidentified clients survive the reload.
    #[must_use]
    pub fn unidentified_store(&self) -> Arc<RwLock<HashMap<IpAddr, UnidentifiedClient>>> {
        Arc::clone(&self.unidentified_clients)
    }

    /// The compiled DNS client source ACL for this registry snapshot.
    ///
    /// This is intentionally independent of [`ClientRegistry::resolve`]: the
    /// admission decision must not touch ARP, RouterOS leases, schedules or
    /// the discovered-client store.
    #[must_use]
    pub fn acl(&self) -> &AclIndex {
        &self.acl
    }

    /// Access the internal MacResolver (e.g. to inject mock ARP entries in tests).
    pub fn mac_resolver(&self) -> &MacResolver {
        &self.mac_resolver
    }

    /// The timezone schedules are evaluated in (`clients.timezone`).
    #[must_use]
    pub fn timezone(&self) -> ClientTimeZone {
        self.timezone
    }

    /// The current instant in the configured `clients.timezone`.
    ///
    /// Pass the result to [`ClientRegistry::resolve`] so cron schedules are
    /// matched against the operator's wall clock, not UTC.
    #[must_use]
    pub fn now(&self) -> DateTime<FixedOffset> {
        self.timezone.now()
    }

    /// Update the RouterOS lease table.
    pub fn update_routeros_leases(&self, leases: Vec<RouterOsLease>) {
        *sito_core::sync::write_or_recover(&self.routeros_leases) = leases;
    }

    /// Snapshot of discovered-but-unconfigured clients, newest first.
    ///
    /// Expired entries ([`UNIDENTIFIED_CLIENT_TTL_HOURS`]) are pruned on read
    /// before the list is sorted. The list is bounded by
    /// [`MAX_UNIDENTIFIED_CLIENTS`] and is intended for administrative
    /// discovery (e.g. an API/UI "create client" flow).
    #[must_use]
    pub fn unidentified_clients(&self) -> Vec<UnidentifiedClient> {
        self.unidentified_clients_at(Utc::now())
    }

    /// Snapshot of discovered clients as of `now`, newest first.
    ///
    /// This is the deterministic form used by tests; production callers use
    /// [`ClientRegistry::unidentified_clients`].
    #[must_use]
    pub fn unidentified_clients_at(&self, now: DateTime<Utc>) -> Vec<UnidentifiedClient> {
        let mut guard = sito_core::sync::write_or_recover(&self.unidentified_clients);
        // Prune on read as well as on insert: a client that stops querying must
        // not remain visible indefinitely just because no new lease arrived.
        guard.retain(|_, client| now - client.last_seen < UNIDENTIFIED_CLIENT_TTL);
        let mut clients: Vec<UnidentifiedClient> = guard.values().cloned().collect();
        drop(guard);
        clients.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then_with(|| a.ip.cmp(&b.ip)));
        clients
    }

    /// Resolves an incoming query's ClientContext to an EffectivePolicy,
    /// and populates any missing fields (client_name, group, mac) in `ctx`.
    ///
    /// `now` is the current instant in the configured `clients.timezone`
    /// (see [`ClientRegistry::now`]); cron schedules are matched against that
    /// wall clock.
    pub fn resolve(&self, ctx: &mut ClientContext, now: DateTime<FixedOffset>) -> EffectivePolicy {
        // 1. Identify client entry
        if let Some((entry, source)) = self.identify(ctx, now) {
            ctx.client_name = Some(entry.name.clone());
            ctx.group = Some(entry.group.clone());
            if ctx.id.is_none() {
                ctx.id = Some(ClientId::new(&entry.name));
                // The registry assigned this id from a resolved entry, so it
                // is authenticated. A pre-existing id may be a raw DoH path /
                // SNI value and keeps whatever flag `identify` set.
                ctx.id_authenticated = true;
            }
            ctx.identity_source = Some(source);
            if ctx.mac.is_none() {
                ctx.mac = self.resolve_known_mac(ctx.ip, entry);
            }

            return self.build_effective_policy(Some(entry), now);
        }

        // 2. Unknown client fallback. Wire-claimed labels are recorded so
        //    display/statistics can show them, but they are never
        //    authenticated policy identity. An ARP MAC that does not belong to
        //    an operator-configured entry is display-only as well unless
        //    `clients.trust_arp` opts into MAC identity.
        //
        //    With `trust_arp`, an ARP-resolved MAC is a trusted
        //    `IdentitySource::Mac` even when no entry lists it. This is
        //    MAC-only: no name/group is invented and no other ARP attribute is
        //    consulted. A trusted identity produced earlier in the chain (for
        //    example a verified RouterOS lease name) is kept, while untrusted
        //    wire labels (`TlsSni`/`DohPath`) are replaced by the trusted MAC.
        if self.config.trust_arp
            && !ctx.identity_source.is_some_and(IdentitySource::is_trusted)
            && let Some(mac) = self.mac_resolver.resolve_mac(ctx.ip)
        {
            ctx.mac = Some(mac);
            ctx.identity_source = Some(IdentitySource::Mac);
        }

        if ctx.identity_source.is_none() {
            ctx.identity_source = if ctx.sni.is_some() {
                Some(IdentitySource::TlsSni)
            } else if ctx.id.is_some() {
                Some(IdentitySource::DohPath)
            } else {
                None
            };
        }
        self.build_effective_policy(None, now)
    }

    fn resolve_known_mac(&self, ip: IpAddr, entry: &ClientEntryConfig) -> Option<String> {
        if (!self.index.macs.is_empty() || self.config.trust_arp)
            && let Some(mac) = self.mac_resolver.resolve_mac(ip)
        {
            return Some(mac);
        }
        if let Ok(leases) = self.routeros_leases.read()
            && let Some(lease) = leases.iter().find(|l| l.verified && l.ip == Some(ip))
        {
            return Some(lease.mac.clone());
        }
        entry.ids.iter().find_map(|id| normalize_mac_id(id))
    }

    fn identify(
        &self,
        ctx: &mut ClientContext,
        now: DateTime<FixedOffset>,
    ) -> Option<(&ClientEntryConfig, IdentitySource)> {
        // 1. Shared-secret ClientID from DoH path or DoT/DoQ SNI subdomain.
        //    Only secrets configured in `clients.client_id_secrets` count;
        //    display names and arbitrary SNI labels never identify a client.
        if let Some((matched, matched_by_sni)) = self.match_by_client_id_or_sni(ctx) {
            if matched_by_sni {
                // DoH3 can carry both a client-supplied path id and a
                // configured-secret SNI. The SNI authenticated the entry, not
                // the path id, so replace `ctx.id` with the registry-resolved
                // identity before marking it authenticated.
                ctx.id = Some(ClientId::new(&matched.name));
            }
            // The id or SNI label carried a configured shared secret, so the
            // registry vouches for the (possibly rewritten) id. IP/MAC/
            // RouterOS matches below do not authenticate a pre-existing
            // client-supplied id.
            ctx.id_authenticated = true;
            return Some((matched, IdentitySource::Secret));
        }

        // 2. Static IP / CIDR matching (most specific prefix wins)
        if let Some((matched, source)) = self.match_by_ip_or_cidr(ctx.ip) {
            return Some((matched, source));
        }

        // 3. Local MAC matching. Skipped entirely when no entry declares a MAC
        //    identity and `clients.trust_arp` is off: the ARP snapshot is then
        //    never consulted on the query path (the background refresher is
        //    not even started).
        if (!self.index.macs.is_empty() || self.config.trust_arp)
            && let Some(mac) = self.mac_resolver.resolve_mac(ctx.ip)
        {
            ctx.mac = Some(mac.clone());
            if let Some(matched) = self.match_by_mac(&mac) {
                return Some((matched, IdentitySource::Mac));
            }
        }

        // 4. RouterOS lease table match (verified leases only)
        if let Some(matched) = self.match_by_routeros(ctx, now) {
            return Some((matched, IdentitySource::RouterOs));
        }

        None
    }

    fn entry_for_secret(&self, candidate: &str) -> Option<&ClientEntryConfig> {
        let mut matched_idx: Option<usize> = None;
        for (secret, &idx) in &self.index.secrets {
            if constant_time_eq(secret.as_bytes(), candidate.as_bytes()) {
                match matched_idx {
                    Some(prev) if prev <= idx => {}
                    _ => matched_idx = Some(idx),
                }
            }
        }
        matched_idx.and_then(|idx| self.config.entries.get(idx))
    }

    /// Returns the matched entry and whether the match came from the SNI label
    /// rather than the direct `ctx.id` secret.
    fn match_by_client_id_or_sni(&self, ctx: &ClientContext) -> Option<(&ClientEntryConfig, bool)> {
        if self.index.secrets.is_empty() {
            // Path/SNI identity is disabled (safe default).
            return None;
        }

        // Direct shared-secret ClientID (DoH path, or full SNI set by DoQ).
        if let Some(ref cid) = ctx.id
            && let Some(entry) = self.entry_for_secret(cid.as_str())
        {
            return Some((entry, false));
        }

        // SNI match: {secret}.dns.domain or {secret}.sub.domain. The candidate
        // must be the configured secret itself.
        if let Some(ref sni) = ctx.sni {
            let sni_lower = sni.to_ascii_lowercase();
            if let Some(candidate) = extract_id_from_sni(&sni_lower)
                && let Some(entry) = self.entry_for_secret(candidate)
            {
                return Some((entry, true));
            }
        }

        None
    }

    fn match_by_ip_or_cidr(
        &self,
        client_ip: IpAddr,
    ) -> Option<(&ClientEntryConfig, IdentitySource)> {
        // An exact host address is the most specific match possible.
        if let Some(&idx) = self.index.exact_ips.get(&client_ip) {
            return self
                .config
                .entries
                .get(idx)
                .map(|entry| (entry, IdentitySource::Ip));
        }

        // Otherwise use the longest matching prefix; ties keep the first
        // configured entry so behavior is deterministic.
        let mut best: Option<(u8, usize)> = None;
        for (network, idx) in &self.index.subnets {
            if !network.contains(client_ip) {
                continue;
            }
            match best {
                Some((best_prefix, _)) if best_prefix >= network.prefix() => {}
                _ => best = Some((network.prefix(), *idx)),
            }
        }
        best.and_then(|(_, idx)| {
            self.config
                .entries
                .get(idx)
                .map(|entry| (entry, IdentitySource::Cidr))
        })
    }

    fn match_by_mac(&self, mac: &str) -> Option<&ClientEntryConfig> {
        let normalized = mac.to_ascii_lowercase();
        self.index
            .macs
            .get(&normalized)
            .and_then(|&idx| self.config.entries.get(idx))
    }

    fn match_by_routeros(
        &self,
        ctx: &mut ClientContext,
        now: DateTime<FixedOffset>,
    ) -> Option<&ClientEntryConfig> {
        // DHCP hostnames/comments are client-controlled. They only participate
        // in identification when the operator explicitly opts in; MAC/IP lease
        // matching stays active either way.
        let trust_names = self.config.trust_routeros_lease_names;
        let leases = sito_core::sync::read_or_recover(&self.routeros_leases);

        for lease in leases.iter() {
            if !lease.verified {
                continue;
            }
            let matches_ip = lease.ip == Some(ctx.ip);
            let matches_mac = ctx
                .mac
                .as_ref()
                .is_some_and(|m| m.eq_ignore_ascii_case(&lease.mac));

            if matches_ip || matches_mac {
                if ctx.mac.is_none() {
                    ctx.mac = Some(lease.mac.clone());
                }

                // Check if this lease matches any client entry
                for entry in &self.config.entries {
                    if trust_names
                        && let Some(ref h) = lease.hostname
                        && entry.name.eq_ignore_ascii_case(h)
                    {
                        return Some(entry);
                    }
                    for id in &entry.ids {
                        if normalize_mac_id(id).is_some_and(|m| m.eq_ignore_ascii_case(&lease.mac))
                        {
                            return Some(entry);
                        }
                        if !trust_names {
                            continue;
                        }
                        if let Some(ref h) = lease.hostname
                            && id.eq_ignore_ascii_case(h)
                        {
                            return Some(entry);
                        }
                        if let Some(ref c) = lease.comment
                            && id.eq_ignore_ascii_case(c)
                        {
                            return Some(entry);
                        }
                    }
                }

                // Detected but undefined client
                self.record_unidentified(ctx.ip, lease, now);

                if trust_names
                    && ctx.client_name.is_none()
                    && let Some(ref hostname) = lease.hostname
                {
                    ctx.client_name = Some(hostname.clone());
                    // The name came from a verified lease and the operator
                    // opted into trusting lease names: record the actual
                    // provenance instead of letting the generic legacy
                    // fallback label it as an IP identity.
                    ctx.identity_source = Some(IdentitySource::RouterOs);
                }
            }
        }

        None
    }

    /// Records a discovered client, bounding the map by age and size.
    fn record_unidentified(&self, ip: IpAddr, lease: &RouterOsLease, now: DateTime<FixedOffset>) {
        let now_utc = now.with_timezone(&Utc);
        let mut unidentified = sito_core::sync::write_or_recover(&self.unidentified_clients);

        // Drop stale entries first; a long-idle client must not pin memory.
        unidentified.retain(|_, client| now_utc - client.last_seen < UNIDENTIFIED_CLIENT_TTL);

        unidentified.insert(
            ip,
            UnidentifiedClient {
                ip,
                mac: Some(lease.mac.clone()),
                hostname: lease.hostname.clone(),
                comment: lease.comment.clone(),
                last_seen: now_utc,
            },
        );

        if unidentified.len() > MAX_UNIDENTIFIED_CLIENTS {
            // Evict the oldest entries; the newest MAX_UNIDENTIFIED_CLIENTS
            // are kept regardless of insertion order.
            let mut by_age: Vec<(IpAddr, DateTime<Utc>)> = unidentified
                .iter()
                .map(|(ip, client)| (*ip, client.last_seen))
                .collect();
            by_age.sort_by_key(|(_, last_seen)| *last_seen);
            let excess = unidentified.len() - MAX_UNIDENTIFIED_CLIENTS;
            for (ip, _) in by_age.into_iter().take(excess) {
                unidentified.remove(&ip);
            }
        }
    }

    fn build_effective_policy(
        &self,
        entry: Option<&ClientEntryConfig>,
        now: DateTime<FixedOffset>,
    ) -> EffectivePolicy {
        let group_name = entry.map_or("default", |e| e.group.as_str());
        let group = self.config.groups.get(group_name);

        let mut policy = EffectivePolicy {
            group_name: group_name.to_string(),
            ..Default::default()
        };

        if let Some(e) = entry {
            policy.client_name = Some(e.name.clone());
            policy.ignore_query_log = e.ignore_query_log;
            policy.ignore_stats = e.ignore_stats;
            policy.use_global_upstreams = e.use_global_upstreams;
            policy.upstreams.clone_from(&e.upstreams);
            policy.upstream_weights.clone_from(&e.upstream_weights);
            policy.trusted = e.trusted;
        }

        if let Some(grp) = group {
            policy.lists.clone_from(&grp.lists);
            policy.custom_rules.clone_from(&grp.custom_rules);
            let group_active = if grp.schedule_enabled {
                if let Some(ref sched) = grp.schedule {
                    sched.is_active(&now)
                } else {
                    true
                }
            } else {
                true
            };

            let filtering_on = grp.filtering && group_active;
            policy.is_filtering_enabled = filtering_on;
            policy.safe_search = filtering_on && grp.safe_search;
            policy.safe_search_youtube = grp
                .safe_search_youtube
                .unwrap_or(YouTubeSafeSearchMode::Strict);
            policy.parental = filtering_on && grp.parental;
            policy.parental_categories = grp.parental_categories.iter().cloned().collect();

            // Evaluate blocked services
            if filtering_on {
                for svc_cfg in &grp.blocked_services {
                    let is_active = if let Some(ref sched) = svc_cfg.schedule {
                        sched.is_active(&now)
                    } else {
                        true
                    };

                    if is_active {
                        policy
                            .active_blocked_services
                            .insert(svc_cfg.service.to_ascii_lowercase());
                    }
                }
            }
        }

        policy
    }
}

/// Extract `{id}` from `{id}.dns.domain` or `{id}.domain.tld` (at least 3 labels).
pub fn extract_id_from_sni(sni: &str) -> Option<&str> {
    let trimmed = sni.trim_end_matches('.');
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() >= 3 && !parts[0].is_empty() {
        return Some(parts[0]);
    }
    None
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Extract and sanitize ClientID from URL path (e.g. `/dns-query/{client_id}`).
pub fn extract_id_from_url_path(path: &str) -> Option<&str> {
    let clean = path.trim_matches('/');
    let segment = if let Some(stripped) = clean.strip_prefix("dns-query/") {
        stripped
    } else {
        clean
    };
    if segment.is_empty()
        || segment.contains('/')
        || segment.contains('\\')
        || segment.contains("..")
    {
        return None;
    }
    Some(segment)
}

/// Builds the static identification index for a client configuration.
fn build_client_index(config: &ClientsConfig) -> ClientIndex {
    let mut index = ClientIndex::default();

    for (entry_idx, entry) in config.entries.iter().enumerate() {
        for id in &entry.ids {
            let id = id.trim();
            // An id that parses as an address or CIDR is never MAC-parsed,
            // even when its hex digits would otherwise look like a MAC (for
            // example `::aa:bb:cc:dd:ee:ff`).
            if let Ok(ip) = id.parse::<IpAddr>() {
                index.exact_ips.entry(ip).or_insert(entry_idx);
                continue;
            }
            // Keep identity matching consistent with the ADR-0011 admission
            // index: a CIDR id with whitespace around `/` is the same value
            // for both, so an opted-in entry cannot admit a client without
            // identifying it (and dropping its group/trusted/upstream policy).
            let cidr = id.split_once('/').map_or_else(
                || id.to_string(),
                |(address, prefix)| format!("{}/{}", address.trim(), prefix.trim()),
            );
            if let Ok(network) = IpNetwork::parse(&cidr) {
                index.subnets.push((network, entry_idx));
                continue;
            }
            if let Some(mac) = normalize_mac_id(id) {
                index.macs.entry(mac).or_insert(entry_idx);
            }
        }

        // Iterate entries (not the hash map) so duplicate secrets resolve
        // deterministically to the first configured entry.
        if let Some(secret) = config.client_id_secrets.get(&entry.name)
            && !secret.is_empty()
        {
            if let Some(&existing) = index.secrets.get(secret) {
                tracing::warn!(
                    entry = %entry.name,
                    other = %config.entries[existing].name,
                    "Duplicate clients.client_id_secrets value; the first entry wins"
                );
            } else {
                index.secrets.insert(secret.clone(), entry_idx);
            }
        }
    }

    for name in config.client_id_secrets.keys() {
        if !config.entries.iter().any(|entry| &entry.name == name) {
            tracing::warn!(
                entry = %name,
                "clients.client_id_secrets references an unknown client entry; \
                 the secret is ignored"
            );
        }
    }

    index
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::str::FromStr;

    fn sample_config() -> ClientsConfig {
        let toml_str = r#"
[[entries]]
name = "Jane's Phone"
ids = ["192.168.1.20", "janes-phone", "AA:BB:CC:DD:EE:FF"]
group = "kids"
ignore_query_log = true

[[entries]]
name = "Office Subnet"
ids = ["10.0.0.0/24"]
group = "office"

[[entries]]
name = "Admin Laptop"
ids = ["admin-laptop"]
group = "admin"
trusted = true

[client_id_secrets]
"Jane's Phone" = "jane-secret-a1"
"Admin Laptop" = "admin-secret-b2"

[groups.kids]
lists = ["OISD"]
safe_search = true
parental = true
[[groups.kids.blocked_services]]
service = "tiktok"

[groups.default]
lists = ["GlobalList"]
"#;
        toml::from_str(toml_str).unwrap()
    }

    #[test]
    fn test_id_by_doh_path() {
        let reg = ClientRegistry::new(sample_config());
        let ip = IpAddr::from_str("172.16.0.5").unwrap();
        let mut ctx = ClientContext::with_id(ip, "jane-secret-a1");

        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Jane's Phone"));
        assert_eq!(policy.group_name, "kids");
        assert!(policy.ignore_query_log);
        assert!(policy.safe_search);
        assert!(policy.active_blocked_services.contains("tiktok"));
        assert_eq!(ctx.client_name.as_deref(), Some("Jane's Phone"));
        assert_eq!(ctx.group.as_deref(), Some("kids"));
        assert!(
            ctx.id_authenticated,
            "a configured shared secret authenticates the id"
        );
    }

    #[test]
    fn test_id_by_dot_sni() {
        let reg = ClientRegistry::new(sample_config());
        let ip = IpAddr::from_str("172.16.0.6").unwrap();
        let mut ctx = ClientContext::with_sni(ip, "jane-secret-a1.dns.home.arpa");

        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Jane's Phone"));
        assert_eq!(policy.group_name, "kids");
    }

    /// DoH3 can send both a path id and a configured-secret SNI. The SNI
    /// authenticates its entry, never the unrelated path id.
    #[test]
    fn test_secret_sni_replaces_untrusted_path_id() {
        let reg = ClientRegistry::new(sample_config());
        let ip = IpAddr::from_str("172.16.0.7").unwrap();
        let mut ctx = ClientContext::with_id(ip, "admin-laptop");
        ctx.sni = Some("jane-secret-a1.dns.home.arpa".to_string());

        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Jane's Phone"));
        assert_eq!(
            ctx.id.as_ref().map(sito_core::ClientId::as_str),
            Some("Jane's Phone"),
            "the secret SNI identity must replace the path-supplied id"
        );
        assert!(ctx.id_authenticated);
    }

    #[test]
    fn test_display_name_and_ids_do_not_grant_identity_by_path() {
        let reg = ClientRegistry::new(sample_config());
        let ip = IpAddr::from_str("8.8.8.8").unwrap();

        // The entry's display name must never authenticate the client.
        let mut ctx = ClientContext::with_id(ip, "Admin Laptop");
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.group_name, "default");
        assert!(!policy.trusted);

        // Neither may a guessable value from `ids` (hostname, IP or MAC).
        let mut ctx = ClientContext::with_id(ip, "admin-laptop");
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.group_name, "default");
        assert!(!policy.trusted);

        // A configured shared secret does authenticate.
        let mut ctx = ClientContext::with_id(ip, "admin-secret-b2");
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Admin Laptop"));
        assert_eq!(policy.group_name, "admin");
        assert!(policy.trusted);
        assert!(ctx.id_authenticated);
    }

    /// P1-9: a client identified by IP keeps its registry identity, but a
    /// path-supplied id remains unauthenticated and cannot be used by consumers
    /// that gate on `id_authenticated`.
    #[test]
    fn test_ip_identified_client_does_not_authenticate_path_id() {
        let reg = ClientRegistry::new(sample_config());
        // 192.168.1.20 belongs to "Jane's Phone".
        let ip = IpAddr::from_str("192.168.1.20").unwrap();
        let mut ctx = ClientContext::with_id(ip, "admin-laptop");
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Jane's Phone"));
        assert!(
            !ctx.id_authenticated,
            "the path id must not become authenticated just because the IP matched"
        );

        // When the client sent no id, the registry fills one from the entry
        // and that id is authenticated.
        let mut ctx = ClientContext::new(ip);
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Jane's Phone"));
        assert_eq!(
            ctx.id.as_ref().map(sito_core::ClientId::as_str),
            Some("Jane's Phone")
        );
        assert!(ctx.id_authenticated);
    }

    #[test]
    fn test_guessable_sni_label_does_not_grant_identity() {
        let reg = ClientRegistry::new(sample_config());
        let ip = IpAddr::from_str("8.8.8.8").unwrap();
        let mut ctx = ClientContext::with_sni(ip, "admin.dns.home.arpa");

        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.group_name, "default");
        assert!(!policy.trusted);
    }

    #[test]
    fn test_id_by_static_ip() {
        let reg = ClientRegistry::new(sample_config());
        let ip = IpAddr::from_str("192.168.1.20").unwrap();
        let mut ctx = ClientContext::new(ip);

        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Jane's Phone"));
        assert_eq!(policy.group_name, "kids");
    }

    #[test]
    fn test_id_by_cidr() {
        let reg = ClientRegistry::new(sample_config());
        let ip = IpAddr::from_str("10.0.0.55").unwrap();
        let mut ctx = ClientContext::new(ip);

        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Office Subnet"));
        assert_eq!(policy.group_name, "office");
    }

    #[test]
    fn test_cidr_longest_prefix_wins() {
        let toml_str = r#"
[[entries]]
name = "Wide"
ids = ["10.0.0.0/8"]
group = "wide"

[[entries]]
name = "Narrow"
ids = ["10.1.2.0/24"]
group = "narrow"

[groups.wide]
[groups.narrow]
"#;
        let cfg: ClientsConfig = toml::from_str(toml_str).unwrap();
        let reg = ClientRegistry::new(cfg);

        // Both subnets match; the /24 must win over the /8 regardless of
        // configuration order.
        let mut ctx = ClientContext::new(IpAddr::from_str("10.1.2.3").unwrap());
        assert_eq!(reg.resolve(&mut ctx, reg.now()).group_name, "narrow");

        let mut ctx = ClientContext::new(IpAddr::from_str("10.9.9.9").unwrap());
        assert_eq!(reg.resolve(&mut ctx, reg.now()).group_name, "wide");

        // An exact host address beats every CIDR block.
        let mut ctx = ClientContext::new(IpAddr::from_str("10.1.2.3").unwrap());
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.group_name, "narrow");
    }

    #[test]
    fn test_id_by_mac() {
        let reg = ClientRegistry::new(sample_config());
        let ip = IpAddr::from_str("192.168.1.99").unwrap();
        let mut arp = HashMap::new();
        arp.insert(ip, "aa:bb:cc:dd:ee:ff".to_string());
        reg.mac_resolver().set_mock_arp(arp);

        let mut ctx = ClientContext::new(ip);
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Jane's Phone"));
        assert_eq!(policy.group_name, "kids");
        assert_eq!(ctx.mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    }

    #[test]
    fn test_bare_hex_id_is_not_treated_as_mac() {
        let toml_str = r#"
[[entries]]
name = "Hex Named"
ids = ["deadbeefcafe"]
group = "hex"

[groups.hex]
"#;
        let cfg: ClientsConfig = toml::from_str(toml_str).unwrap();
        let reg = ClientRegistry::new(cfg);
        let ip = IpAddr::from_str("192.168.1.77").unwrap();
        let mut arp = HashMap::new();
        arp.insert(ip, "de:ad:be:ef:ca:fe".to_string());
        reg.mac_resolver().set_mock_arp(arp);

        let mut ctx = ClientContext::new(ip);
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(
            policy.group_name, "default",
            "a 12-hex-char id is a name, not a MAC address"
        );
        assert_eq!(policy.client_name, None);
        assert_eq!(
            ctx.mac, None,
            "ARP resolution must be skipped entirely when no entry uses MAC identity"
        );

        // The explicit form is still accepted.
        let mut mac_cfg: ClientsConfig = toml::from_str(
            r#"
[[entries]]
name = "Mac Named"
ids = ["mac:deadbeefcafe"]
group = "hex"
[groups.hex]
"#,
        )
        .unwrap();
        mac_cfg.entries[0].ids = vec!["mac:deadbeefcafe".to_string()];
        let reg = ClientRegistry::new(mac_cfg);
        let ip = IpAddr::from_str("192.168.1.78").unwrap();
        let mut arp = HashMap::new();
        arp.insert(ip, "de:ad:be:ef:ca:fe".to_string());
        reg.mac_resolver().set_mock_arp(arp);
        let mut ctx = ClientContext::new(ip);
        assert_eq!(reg.resolve(&mut ctx, reg.now()).group_name, "hex");
    }

    #[test]
    fn test_ip_or_cidr_id_is_never_a_mac_identity() {
        let cfg: ClientsConfig = toml::from_str(
            r#"
[[entries]]
name = "IPv6 Address"
ids = ["::aa:bb:cc:dd:ee:ff"]
group = "ipv6"

[[entries]]
name = "IPv6 Subnet"
ids = ["::aa:bb:cc:dd:ee:ff/128"]
group = "subnet"

[groups.ipv6]
[groups.subnet]
"#,
        )
        .unwrap();

        let index = build_client_index(&cfg);
        assert!(
            index.macs.is_empty(),
            "an id that parses as an IP/CIDR must never become a MAC identity"
        );
        assert!(
            index
                .exact_ips
                .contains_key(&"::aa:bb:cc:dd:ee:ff".parse().unwrap())
        );
        assert_eq!(index.subnets.len(), 1);

        // A client whose ARP MAC matches those hex digits is still not
        // identified by the MAC-shaped address/subnet ids.
        let reg = ClientRegistry::new(cfg);
        let ip = IpAddr::from_str("192.168.1.200").unwrap();
        let mut arp = HashMap::new();
        arp.insert(ip, "aa:bb:cc:dd:ee:ff".to_string());
        reg.mac_resolver().set_mock_arp(arp);
        let mut ctx = ClientContext::new(ip);
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.group_name, "default");
        assert_eq!(
            ctx.mac, None,
            "no entry declares MAC identity, so ARP is not consulted"
        );
    }

    #[test]
    fn test_unverified_routeros_lease_never_identifies_a_client() {
        let reg = ClientRegistry::new(sample_config());
        let ip = IpAddr::from_str("192.168.1.99").unwrap();
        let lease = |verified| RouterOsLease {
            mac: "AA:BB:CC:DD:EE:FF".to_string(),
            ip: Some(ip),
            hostname: Some("janes-phone".to_string()),
            comment: None,
            verified,
        };

        // A lease fetched with TLS verification disabled is unverified:
        // identity matching ignores it.
        reg.update_routeros_leases(vec![lease(false)]);
        let mut unverified_ctx = ClientContext::new(ip);
        let policy = reg.resolve(&mut unverified_ctx, reg.now());
        assert_eq!(policy.group_name, "default");
        assert!(!policy.trusted);
        assert_eq!(
            unverified_ctx.mac, None,
            "an unverified lease must not populate MAC identity"
        );

        // The same lease over a verified TLS connection identifies the entry.
        reg.update_routeros_leases(vec![lease(true)]);
        let mut verified_ctx = ClientContext::new(ip);
        let policy = reg.resolve(&mut verified_ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Jane's Phone"));
        assert_eq!(policy.group_name, "kids");
        assert_eq!(verified_ctx.mac.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
    }

    #[test]
    fn test_routeros_lease_name_not_trusted_by_default() {
        let reg = ClientRegistry::new(sample_config());
        let ip = IpAddr::from_str("192.168.1.150").unwrap();

        let lease = RouterOsLease {
            mac: "11:22:33:44:55:66".to_string(),
            ip: Some(ip),
            hostname: Some("admin-laptop".to_string()),
            comment: Some("Director laptop".to_string()),
            verified: true,
        };
        reg.update_routeros_leases(vec![lease]);

        // A client-controlled DHCP hostname must not grant the entry's
        // group/trusted policy unless explicitly enabled.
        let mut ctx = ClientContext::new(ip);
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.group_name, "default");
        assert!(!policy.trusted);
        assert_eq!(policy.client_name, None);
        // The MAC learned from the lease is still exposed.
        assert_eq!(ctx.mac.as_deref(), Some("11:22:33:44:55:66"));
    }

    #[test]
    fn test_routeros_lease_name_trusted_when_enabled() {
        let mut cfg = sample_config();
        cfg.trust_routeros_lease_names = true;
        let reg = ClientRegistry::new(cfg);
        let ip = IpAddr::from_str("192.168.1.150").unwrap();

        let lease = RouterOsLease {
            mac: "11:22:33:44:55:66".to_string(),
            ip: Some(ip),
            hostname: Some("admin-laptop".to_string()),
            comment: Some("Director laptop".to_string()),
            verified: true,
        };
        reg.update_routeros_leases(vec![lease]);

        let mut ctx = ClientContext::new(ip);
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Admin Laptop"));
        assert_eq!(policy.group_name, "admin");
        assert!(policy.trusted);
        assert_eq!(ctx.client_name.as_deref(), Some("Admin Laptop"));
    }

    #[test]
    fn test_routeros_mac_match_still_works_without_name_trust() {
        let toml_str = r#"
[[entries]]
name = "Known Mac"
ids = ["11:22:33:44:55:66"]
group = "known"

[groups.known]
"#;
        let cfg: ClientsConfig = toml::from_str(toml_str).unwrap();
        let reg = ClientRegistry::new(cfg);
        let ip = IpAddr::from_str("192.168.1.151").unwrap();
        reg.update_routeros_leases(vec![RouterOsLease {
            mac: "11:22:33:44:55:66".to_string(),
            ip: Some(ip),
            hostname: Some("attacker-chosen".to_string()),
            comment: None,
            verified: true,
        }]);

        let mut ctx = ClientContext::new(ip);
        assert_eq!(reg.resolve(&mut ctx, reg.now()).group_name, "known");
    }

    #[test]
    fn test_client_id_secret_beats_ip() {
        let reg = ClientRegistry::new(sample_config());
        // IP matches Jane's Phone, but the shared secret matches Admin Laptop.
        let ip = IpAddr::from_str("192.168.1.20").unwrap();
        let mut ctx = ClientContext::with_id(ip, "admin-secret-b2");

        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Admin Laptop"));
        assert_eq!(policy.group_name, "admin");
        assert!(policy.trusted);
    }

    #[test]
    fn test_unknown_secret_references_are_ignored() {
        let mut cfg = sample_config();
        cfg.client_id_secrets
            .insert("Nobody".to_string(), "orphan-secret".to_string());
        let reg = ClientRegistry::new(cfg);
        let ip = IpAddr::from_str("8.8.8.8").unwrap();
        let mut ctx = ClientContext::with_id(ip, "orphan-secret");

        // The orphan secret is not attached to any entry.
        assert_eq!(reg.resolve(&mut ctx, reg.now()).group_name, "default");
    }

    #[test]
    fn test_routeros_lease_store_is_shared_across_registry_generations() {
        let old = ClientRegistry::new(sample_config());
        let new =
            ClientRegistry::with_routeros_leases(sample_config(), old.routeros_leases_store());

        old.update_routeros_leases(vec![RouterOsLease {
            mac: "AA:BB:CC:DD:EE:01".to_string(),
            ip: None,
            hostname: Some("leased-host".to_string()),
            comment: None,
            verified: true,
        }]);

        // A lease written through the pre-reload registry is visible to the
        // replacement registry (the sync task keeps using the old handle).
        let leases = new.routeros_leases_store();
        let leases = leases.read().unwrap();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].hostname.as_deref(), Some("leased-host"));
    }

    #[test]
    fn test_unidentified_store_is_shared_across_registry_generations() {
        let old = ClientRegistry::new(sample_config());
        let ip: IpAddr = "192.168.77.10".parse().unwrap();
        old.update_routeros_leases(vec![RouterOsLease {
            mac: "AA:BB:CC:DD:EE:02".to_string(),
            ip: Some(ip),
            hostname: Some("discovered-host".to_string()),
            comment: None,
            verified: true,
        }]);
        let mut ctx = ClientContext::new(ip);
        let _ = old.resolve(&mut ctx, old.now());
        assert_eq!(old.unidentified_clients().len(), 1);

        let new = ClientRegistry::with_stores(
            sample_config(),
            old.routeros_leases_store(),
            old.unidentified_store(),
        );
        let list = new.unidentified_clients();
        assert_eq!(list.len(), 1, "discovery must survive a registry reload");
        assert_eq!(list[0].ip, ip);
        assert_eq!(list[0].hostname.as_deref(), Some("discovered-host"));
    }

    #[test]
    fn test_fallback_to_default_unknown_client() {
        let reg = ClientRegistry::new(sample_config());
        let ip = IpAddr::from_str("8.8.8.8").unwrap();
        let mut ctx = ClientContext::new(ip);

        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name, None);
        assert_eq!(policy.group_name, "default");
        assert_eq!(policy.lists, vec!["GlobalList"]);
    }

    #[test]
    fn test_schedule_uses_configured_timezone() {
        let toml_str = r#"
timezone = "+05:00"

[[entries]]
name = "Kid"
ids = ["192.168.1.30"]
group = "kids"

[groups.kids]
schedule_enabled = true
schedule = "0 0 15-21 * * MON-FRI"
"#;
        let cfg: ClientsConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.timezone.to_string(), "+05:00");
        let reg = ClientRegistry::new(cfg);

        // Monday 2026-09-07: 10:00 UTC is 15:00 at UTC+05:00.
        let at_15_local = Utc.with_ymd_and_hms(2026, 9, 7, 10, 0, 0).unwrap();
        let mut ctx = ClientContext::new(IpAddr::from_str("192.168.1.30").unwrap());
        let policy = reg.resolve(&mut ctx, reg.timezone().at_utc(at_15_local));
        assert!(
            policy.is_filtering_enabled,
            "the 15:00-21:00 local window must be active at 10:00 UTC"
        );

        // 09:59:59 UTC is 14:59:59 local: outside the window.
        let before_window = Utc.with_ymd_and_hms(2026, 9, 7, 9, 59, 59).unwrap();
        let mut ctx = ClientContext::new(IpAddr::from_str("192.168.1.30").unwrap());
        let policy = reg.resolve(&mut ctx, reg.timezone().at_utc(before_window));
        assert!(
            !policy.is_filtering_enabled,
            "14:59:59 local must be outside the window"
        );
    }

    #[test]
    fn test_schedule_enabled_without_schedule_is_always_active() {
        // Pins the documented behaviour: `schedule_enabled = true` without a
        // `schedule` does not disable filtering, it leaves the group active at
        // all times (the same as `schedule_enabled = false`).
        let cfg: ClientsConfig = toml::from_str(
            r#"
[[entries]]
name = "Kid"
ids = ["192.168.1.31"]
group = "kids"

[groups.kids]
schedule_enabled = true
"#,
        )
        .unwrap();
        let reg = ClientRegistry::new(cfg);

        for (hour, minute) in [(3, 0), (12, 0), (23, 59)] {
            let at = Utc.with_ymd_and_hms(2026, 9, 7, hour, minute, 0).unwrap();
            let mut ctx = ClientContext::new(IpAddr::from_str("192.168.1.31").unwrap());
            let policy = reg.resolve(&mut ctx, reg.timezone().at_utc(at));
            assert_eq!(
                policy.group_name, "kids",
                "the test must resolve the configured group, not the default group"
            );
            assert!(
                policy.is_filtering_enabled,
                "schedule_enabled without schedule must stay active at {hour:02}:{minute:02}"
            );
        }
    }

    #[test]
    fn test_schedule_timezone_default_is_local() {
        let cfg: ClientsConfig = toml::from_str("").unwrap();
        assert!(cfg.timezone.is_local());
        let reg = ClientRegistry::new(cfg);
        assert!(reg.timezone().is_local());
    }

    fn routeros_lease(ip: IpAddr, hostname: Option<&str>) -> RouterOsLease {
        RouterOsLease {
            mac: "11:22:33:44:55:66".to_string(),
            ip: Some(ip),
            hostname: hostname.map(str::to_string),
            comment: None,
            verified: true,
        }
    }

    #[test]
    fn test_unidentified_clients_are_bounded() {
        let reg = ClientRegistry::new(ClientsConfig::default());
        let base = Utc.with_ymd_and_hms(2026, 9, 7, 12, 0, 0).unwrap();

        for i in 0..(MAX_UNIDENTIFIED_CLIENTS + 8) {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i as u32));
            reg.update_routeros_leases(vec![routeros_lease(ip, None)]);
            let mut ctx = ClientContext::new(ip);
            let now = base + TimeDelta::seconds(i64::try_from(i).expect("small loop index"));
            let _ = reg.resolve(&mut ctx, reg.timezone().at_utc(now));
        }

        let list = reg.unidentified_clients_at(base);
        assert_eq!(list.len(), MAX_UNIDENTIFIED_CLIENTS);
        // The oldest entries are evicted; the newest survive.
        let oldest = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000));
        assert!(!list.iter().any(|client| client.ip == oldest));
        let newest = IpAddr::V4(std::net::Ipv4Addr::from(
            0x0a00_0000 + (MAX_UNIDENTIFIED_CLIENTS + 7) as u32,
        ));
        assert!(list.iter().any(|client| client.ip == newest));
        // Newest-first ordering.
        assert_eq!(list[0].ip, newest);
    }

    #[test]
    fn test_unidentified_clients_prunes_expired_on_read() {
        let reg = ClientRegistry::new(ClientsConfig::default());
        let base = Utc.with_ymd_and_hms(2026, 9, 7, 12, 0, 0).unwrap();

        let old_ip = IpAddr::from_str("10.10.10.10").unwrap();
        reg.update_routeros_leases(vec![routeros_lease(old_ip, None)]);
        let mut ctx = ClientContext::new(old_ip);
        let _ = reg.resolve(&mut ctx, reg.timezone().at_utc(base));
        assert_eq!(reg.unidentified_clients_at(base).len(), 1);

        // Reading 25 h later prunes the stale entry even though no insert (and
        // therefore no write-path retain) has happened.
        assert!(
            reg.unidentified_clients_at(base + TimeDelta::hours(25))
                .is_empty(),
            "expired clients must disappear on read"
        );
        // The pruning is persisted in the store, not just hidden from the view.
        assert_eq!(reg.unidentified_clients_at(base).len(), 0);

        // A fresh client seen after the stale one expires is the only survivor.
        let new_ip = IpAddr::from_str("10.10.10.11").unwrap();
        reg.update_routeros_leases(vec![routeros_lease(new_ip, None)]);
        let mut ctx = ClientContext::new(new_ip);
        let _ = reg.resolve(&mut ctx, reg.timezone().at_utc(base + TimeDelta::hours(25)));

        let list = reg.unidentified_clients_at(base + TimeDelta::hours(25));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].ip, new_ip);
        assert_eq!(list[0].last_seen, base + TimeDelta::hours(25));
    }

    #[test]
    fn test_mac_populated_on_ip_and_secret_matches() {
        let reg = ClientRegistry::new(sample_config());
        let ip = IpAddr::from_str("192.168.1.20").unwrap();
        let mut ctx = ClientContext::new(ip);
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Jane's Phone"));
        assert_eq!(ctx.mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    }

    #[test]
    fn test_trusted_routeros_hostname_without_entry_keeps_routeros_provenance() {
        use sito_core::IdentitySource;

        let mut cfg = sample_config();
        cfg.trust_routeros_lease_names = true;
        let reg = ClientRegistry::new(cfg);
        let ip = "192.168.1.160".parse().unwrap();
        reg.update_routeros_leases(vec![RouterOsLease {
            mac: "11:22:33:44:55:77".to_string(),
            ip: Some(ip),
            hostname: Some("unmapped-host".to_string()),
            comment: None,
            verified: true,
        }]);

        let mut ctx = ClientContext::new(ip);
        reg.resolve(&mut ctx, reg.now());
        assert_eq!(ctx.client_name.as_deref(), Some("unmapped-host"));
        assert_eq!(
            ctx.identity_source,
            Some(IdentitySource::RouterOs),
            "a trusted verified lease name must keep RouterOS provenance"
        );
        assert!(ctx.may_match_client_exception());
    }

    #[test]
    fn test_identity_source_is_recorded_for_authenticated_matches() {
        use sito_core::IdentitySource;

        let reg = ClientRegistry::new(sample_config());

        // Exact IP.
        let mut ip_ctx = ClientContext::new("192.168.1.20".parse().unwrap());
        reg.resolve(&mut ip_ctx, reg.now());
        assert_eq!(ip_ctx.identity_source, Some(IdentitySource::Ip));
        assert!(ip_ctx.may_match_client_exception());

        // CIDR.
        let mut cidr_ctx = ClientContext::new("10.0.0.55".parse().unwrap());
        reg.resolve(&mut cidr_ctx, reg.now());
        assert_eq!(cidr_ctx.identity_source, Some(IdentitySource::Cidr));
        assert!(cidr_ctx.may_match_client_exception());

        // Configured shared secret.
        let mut secret_ctx =
            ClientContext::with_id("172.16.0.5".parse().unwrap(), "jane-secret-a1");
        reg.resolve(&mut secret_ctx, reg.now());
        assert_eq!(secret_ctx.identity_source, Some(IdentitySource::Secret));
        assert!(secret_ctx.may_match_secret_rules());

        // MAC from ARP for an operator-configured MAC entry.
        let mut mac_ctx = ClientContext::new("192.168.1.99".parse().unwrap());
        let mut arp = HashMap::new();
        arp.insert(
            "192.168.1.99".parse().unwrap(),
            "aa:bb:cc:dd:ee:ff".to_string(),
        );
        reg.mac_resolver().set_mock_arp(arp);
        reg.resolve(&mut mac_ctx, reg.now());
        assert_eq!(mac_ctx.identity_source, Some(IdentitySource::Mac));
        assert!(mac_ctx.may_match_client_exception());

        // Verified RouterOS lease.
        let lease_ip = "192.168.1.151".parse().unwrap();
        reg.update_routeros_leases(vec![RouterOsLease {
            mac: "AA:BB:CC:DD:EE:FF".to_string(),
            ip: Some(lease_ip),
            hostname: None,
            comment: None,
            verified: true,
        }]);
        let mut routeros_ctx = ClientContext::new(lease_ip);
        reg.resolve(&mut routeros_ctx, reg.now());
        assert_eq!(routeros_ctx.identity_source, Some(IdentitySource::RouterOs));
        assert!(routeros_ctx.may_match_client_exception());
    }

    #[test]
    fn test_identity_source_is_untrusted_for_wire_claims_and_unverified_leases() {
        use sito_core::IdentitySource;

        let reg = ClientRegistry::new(sample_config());

        // Unmatched DoH path label.
        let mut doh_ctx = ClientContext::with_id("8.8.8.8".parse().unwrap(), "guessable");
        reg.resolve(&mut doh_ctx, reg.now());
        assert_eq!(doh_ctx.identity_source, Some(IdentitySource::DohPath));
        assert!(!doh_ctx.may_match_client_exception());
        assert!(!doh_ctx.may_match_secret_rules());

        // Unmatched TLS SNI label.
        let mut sni_ctx =
            ClientContext::with_sni("8.8.8.8".parse().unwrap(), "guessable.dns.example");
        reg.resolve(&mut sni_ctx, reg.now());
        assert_eq!(sni_ctx.identity_source, Some(IdentitySource::TlsSni));
        assert!(!sni_ctx.may_match_client_exception());

        // An unverified RouterOS lease never grants an authenticated source.
        let lease_ip = "192.168.1.152".parse().unwrap();
        reg.update_routeros_leases(vec![RouterOsLease {
            mac: "AA:BB:CC:DD:EE:FF".to_string(),
            ip: Some(lease_ip),
            hostname: Some("janes-phone".to_string()),
            comment: None,
            verified: false,
        }]);
        let mut ctx = ClientContext::new(lease_ip);
        reg.resolve(&mut ctx, reg.now());
        assert_ne!(
            ctx.identity_source,
            Some(IdentitySource::RouterOs),
            "an unverified lease must not authenticate identity"
        );
        assert!(!ctx.may_match_client_exception());

        // An ARP MAC that is not listed on any entry is display-only by
        // default: it does not become a policy identity (D10: unlisted ARP
        // MAC identity requires the `clients.trust_arp` opt-in).
        let arp_ip: std::net::IpAddr = "9.9.9.9".parse().unwrap();
        let mut arp = HashMap::new();
        arp.insert(arp_ip, "00:11:22:33:44:55".to_string());
        reg.mac_resolver().set_mock_arp(arp);
        let mut mac_ctx = ClientContext::new(arp_ip);
        reg.resolve(&mut mac_ctx, reg.now());
        assert_eq!(mac_ctx.mac.as_deref(), Some("00:11:22:33:44:55"));
        assert_eq!(mac_ctx.identity_source, None);
        assert!(!mac_ctx.may_match_client_exception());
    }

    #[test]
    fn test_unlisted_arp_mac_is_display_only_without_trust_arp() {
        let mut cfg = sample_config();
        cfg.trust_arp = false;
        let reg = ClientRegistry::new(cfg);

        let ip: IpAddr = "9.9.9.9".parse().unwrap();
        let mut arp = HashMap::new();
        arp.insert(ip, "00:11:22:33:44:55".to_string());
        reg.mac_resolver().set_mock_arp(arp);

        let mut ctx = ClientContext::new(ip);
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(ctx.mac.as_deref(), Some("00:11:22:33:44:55"));
        assert_eq!(
            ctx.identity_source, None,
            "without trust_arp an unlisted ARP MAC stays display-only"
        );
        assert!(!ctx.may_match_client_exception());
        assert!(!ctx.may_match_secret_rules());
        assert_eq!(policy.client_name, None);
        assert_eq!(policy.group_name, "default");
    }

    #[test]
    fn test_trust_arp_grants_mac_identity_for_unlisted_mac() {
        use sito_core::IdentitySource;

        let mut cfg = sample_config();
        cfg.trust_arp = true;
        let reg = ClientRegistry::new(cfg);

        let ip: IpAddr = "9.9.9.9".parse().unwrap();
        let mut arp = HashMap::new();
        arp.insert(ip, "00:11:22:33:44:55".to_string());
        reg.mac_resolver().set_mock_arp(arp);

        let mut ctx = ClientContext::new(ip);
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(ctx.mac.as_deref(), Some("00:11:22:33:44:55"));
        assert_eq!(
            ctx.identity_source,
            Some(IdentitySource::Mac),
            "trust_arp makes an unlisted ARP MAC a trusted identity"
        );
        assert!(ctx.may_match_client_exception());
        assert!(ctx.may_match_secret_rules());
        assert_eq!(ctx.client_name, None, "a MAC must not invent a client name");
        assert_eq!(ctx.group, None, "a MAC must not invent a group");
        assert_eq!(ctx.id, None, "a MAC must not invent a client id");
        assert_eq!(policy.client_name, None);
        assert_eq!(policy.group_name, "default");
        assert!(!policy.trusted);

        let identity = ctx.identity().expect("MAC identity");
        assert_eq!(identity.source, IdentitySource::Mac);
        assert_eq!(identity.mac.as_deref(), Some("00:11:22:33:44:55"));
        assert_eq!(identity.name, None);
        assert_eq!(identity.group, None);
    }

    #[test]
    fn test_trust_arp_is_off_by_default_and_configured_mac_still_works() {
        use sito_core::IdentitySource;

        // A MAC listed on an entry is a MAC identity regardless of trust_arp.
        let reg = ClientRegistry::new(sample_config());
        let ip = "192.168.1.99".parse().unwrap();
        let mut arp = HashMap::new();
        arp.insert(ip, "aa:bb:cc:dd:ee:ff".to_string());
        reg.mac_resolver().set_mock_arp(arp);

        let mut ctx = ClientContext::new(ip);
        let policy = reg.resolve(&mut ctx, reg.now());
        assert_eq!(policy.client_name.as_deref(), Some("Jane's Phone"));
        assert_eq!(ctx.identity_source, Some(IdentitySource::Mac));
        assert!(ctx.may_match_client_exception());
    }

    #[test]
    fn test_trust_arp_never_overrides_stronger_identity() {
        use sito_core::IdentitySource;

        let mut cfg = sample_config();
        cfg.trust_arp = true;
        let reg = ClientRegistry::new(cfg);

        let mut arp = HashMap::new();
        arp.insert(
            "192.168.1.20".parse().unwrap(),
            "02:00:00:00:00:01".to_string(),
        );
        arp.insert(
            "10.0.0.55".parse().unwrap(),
            "02:00:00:00:00:02".to_string(),
        );
        arp.insert(
            "172.16.0.5".parse().unwrap(),
            "02:00:00:00:00:03".to_string(),
        );
        reg.mac_resolver().set_mock_arp(arp);

        // Exact IP still wins; the MAC is recorded for display and MAC
        // matchers without changing identity provenance.
        let mut ip_ctx = ClientContext::new("192.168.1.20".parse().unwrap());
        let ip_policy = reg.resolve(&mut ip_ctx, reg.now());
        assert_eq!(ip_ctx.identity_source, Some(IdentitySource::Ip));
        assert_eq!(ip_policy.client_name.as_deref(), Some("Jane's Phone"));
        assert_eq!(ip_ctx.mac.as_deref(), Some("02:00:00:00:00:01"));

        // CIDR still wins.
        let mut cidr_ctx = ClientContext::new("10.0.0.55".parse().unwrap());
        let cidr_policy = reg.resolve(&mut cidr_ctx, reg.now());
        assert_eq!(cidr_ctx.identity_source, Some(IdentitySource::Cidr));
        assert_eq!(cidr_policy.client_name.as_deref(), Some("Office Subnet"));
        assert_eq!(cidr_ctx.mac.as_deref(), Some("02:00:00:00:00:02"));

        // A configured shared secret still wins.
        let mut secret_ctx =
            ClientContext::with_id("172.16.0.5".parse().unwrap(), "jane-secret-a1");
        reg.resolve(&mut secret_ctx, reg.now());
        assert_eq!(secret_ctx.identity_source, Some(IdentitySource::Secret));
        assert_eq!(secret_ctx.client_name.as_deref(), Some("Jane's Phone"));
        assert_eq!(secret_ctx.mac.as_deref(), Some("02:00:00:00:00:03"));

        // A verified RouterOS lease name is trusted identity too and must not
        // be downgraded to the ARP MAC.
        let mut routeros_cfg = sample_config();
        routeros_cfg.trust_arp = true;
        routeros_cfg.trust_routeros_lease_names = true;
        let reg = ClientRegistry::new(routeros_cfg);
        let lease_ip: IpAddr = "192.168.1.160".parse().unwrap();
        let mut arp = HashMap::new();
        arp.insert(lease_ip, "02:00:00:00:00:04".to_string());
        reg.mac_resolver().set_mock_arp(arp);
        reg.update_routeros_leases(vec![RouterOsLease {
            mac: "02:00:00:00:00:04".to_string(),
            ip: Some(lease_ip),
            hostname: Some("unmapped-host".to_string()),
            comment: None,
            verified: true,
        }]);

        let mut ctx = ClientContext::new(lease_ip);
        reg.resolve(&mut ctx, reg.now());
        assert_eq!(ctx.identity_source, Some(IdentitySource::RouterOs));
        assert_eq!(ctx.client_name.as_deref(), Some("unmapped-host"));
        assert_eq!(ctx.mac.as_deref(), Some("02:00:00:00:00:04"));
    }

    #[test]
    fn test_spaced_entry_cidr_admission_and_identity_agree() {
        let mut config = ClientsConfig::default();
        config.acl.allow_entry_ids = true;
        config.entries = vec![ClientEntryConfig {
            name: "spaced".to_string(),
            ids: vec![" 192.0.2.55 / 24 ".to_string()],
            group: "default".to_string(),
            ignore_query_log: false,
            ignore_stats: false,
            use_global_upstreams: true,
            upstreams: None,
            upstream_weights: Default::default(),
            trusted: false,
        }];

        let registry = ClientRegistry::new(config);
        let ip: IpAddr = "192.0.2.77".parse().unwrap();
        assert_eq!(
            registry.acl().decide(ip).action,
            crate::acl::AclAction::Allow,
            "the admission index trims around '/'"
        );

        let mut client = ClientContext::new(ip);
        registry.resolve(&mut client, registry.now());
        assert_eq!(
            client.client_name.as_deref(),
            Some("spaced"),
            "identity resolution must trim the same CIDR id"
        );
    }

    #[test]
    fn test_two_label_sni_does_not_extract_client_id() {
        assert_eq!(extract_id_from_sni("dns.google"), None);
        assert_eq!(extract_id_from_sni("example.com."), None);
        assert_eq!(
            extract_id_from_sni("client1.dns.example.com"),
            Some("client1")
        );
    }
}
