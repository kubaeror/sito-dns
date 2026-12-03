//! Client and group policy configuration structures per section 9.1.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

use crate::safe_search::YouTubeSafeSearchMode;
use crate::schedule::Schedule;
use crate::timezone::ClientTimeZone;

/// What happens to a DNS query whose source matches no explicit ACL rule
/// (ADR-0011). Kept as a typed enum so an invalid value is rejected at load
/// time instead of silently defaulting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AclDefaultPolicy {
    /// Admit the query (compatibility default; upgrades stay allow).
    #[default]
    Allow,
    /// Refuse the query (fresh-install wizard policy).
    Deny,
}

impl AclDefaultPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// What a denied client receives (ADR-0011).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AclDenyResponse {
    /// Send a normal DNS REFUSED (RCODE 5) response.
    #[default]
    Refused,
    /// Send no DNS response at all; DoH/DoH3 return HTTP 204.
    Drop,
}

impl AclDenyResponse {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Drop => "drop",
        }
    }
}

/// Typed writers (client API, UI, HA apply) must not materialize the
/// compatibility default. Only migration and the first-boot wizard write it
/// explicitly.
#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip predicate signature
fn is_default_policy(policy: &AclDefaultPolicy) -> bool {
    *policy == AclDefaultPolicy::Allow
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip predicate signature
fn is_default_deny_response(response: &AclDenyResponse) -> bool {
    *response == AclDenyResponse::Refused
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip predicate signature
fn is_false(value: &bool) -> bool {
    !*value
}

/// Source-address admission rules for the DNS listeners (ADR-0011).
///
/// This is shared configuration: it is part of the HA bundle and its decision
/// depends only on the observed peer address, never on DoH path/SNI, MAC, ARP,
/// RouterOS leases, headers or groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ClientAclConfig {
    /// IPv4/IPv6 addresses or CIDR blocks whose sources may use the listeners.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// IPv4/IPv6 addresses or CIDR blocks that are always denied. Deny wins
    /// over every allow rule regardless of prefix length.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
    /// Treat static IP/CIDR values in `clients.entries[].ids` as allow rules.
    /// Off by default: an entry is identity/policy, not admission.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_entry_ids: bool,
    /// Response for a denied source.
    #[serde(default, skip_serializing_if = "is_default_deny_response")]
    pub deny_response: AclDenyResponse,
}

impl ClientAclConfig {
    /// True when no ACL key differs from its typed default. Used by typed
    /// serialization (client API, UI, HA apply) to omit an inert table; the
    /// same defaults are also skipped field-by-field when the table is kept.
    #[must_use]
    pub fn is_inert(&self) -> bool {
        self.allow.is_empty()
            && self.deny.is_empty()
            && !self.allow_entry_ids
            && self.deny_response == AclDenyResponse::Refused
    }
}

/// Clients configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ClientsConfig {
    /// What happens when no explicit rule matches (ADR-0011). Defaults to
    /// `"allow"` so upgrades and hand-written configs are unchanged.
    #[serde(default, skip_serializing_if = "is_default_policy")]
    pub default_policy: AclDefaultPolicy,
    /// Source-address admission rules for the DNS listeners.
    #[serde(default, skip_serializing_if = "ClientAclConfig::is_inert")]
    pub acl: ClientAclConfig,
    /// Timezone used to evaluate group and blocked-service cron schedules
    /// (default: `"local"`, the host's system timezone).
    ///
    /// Accepted values:
    /// - `"local"` (default) or `"system"` — the host's system timezone,
    ///   resolved for each evaluated timestamp (DST-aware).
    /// - `"UTC"`, `"GMT"` or `"Z"`.
    /// - a fixed numeric UTC offset such as `"+02:00"`, `"-05:30"`, `"+0530"`
    ///   or `"UTC+2"` — no DST transitions.
    ///
    /// IANA zone names (`"Europe/Warsaw"`) are rejected at config-parse time
    /// because this build does not link a timezone database (`chrono-tz` is
    /// not a workspace dependency); use a fixed offset instead. Before this
    /// setting existed, schedules were always evaluated in UTC, so a window
    /// like `0 0 15-21 * * MON-FRI` silently shifted by the host's UTC offset.
    #[serde(default, skip_serializing_if = "ClientTimeZone::is_local")]
    pub timezone: ClientTimeZone,
    #[serde(default)]
    pub entries: Vec<ClientEntryConfig>,
    #[serde(default)]
    pub groups: HashMap<String, ClientGroupConfig>,
    /// Shared secrets enabling DoH path / DoT SNI client authentication,
    /// keyed by the client entry `name`.
    ///
    /// Empty by default ("off"): DoH path and DoT SNI values never grant a
    /// client entry's group/upstreams/trusted policy on their own, because
    /// those values are attacker-controlled (any client may present
    /// `/dns-query/<name>` or `<name>.dns.example.com`) and usually guessable.
    /// When an entry is listed here, a client presenting the exact secret as
    /// its DoH path segment or as the first label of the DoT/DoQ SNI is
    /// identified as that entry. Secrets are compared byte-for-byte; use
    /// lowercase values for SNI authentication (DNS names are lowercased).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub client_id_secrets: HashMap<String, String>,
    /// Trust RouterOS DHCP lease `host-name`/`comment` values as client
    /// identity (default `false`).
    ///
    /// Lease names are client-controlled (a DHCP client picks its own
    /// hostname), so by default they are informational only and never map to
    /// a client entry's group/trusted policy. Enable only on a trusted LAN
    /// where DHCP leases are managed by the operator.
    #[serde(default)]
    pub trust_routeros_lease_names: bool,
    /// Trust a MAC address learned from the local ARP table as client
    /// identity even when no client entry lists that MAC (default `false`).
    ///
    /// When enabled, a query's source IP is resolved against the ARP snapshot
    /// and the MAC is recorded as a trusted `IdentitySource::Mac` identity, so
    /// `$client` MAC rules and rewrite `exception_clients` can match it. Only
    /// the MAC is trusted: ARP hostnames and every other ARP attribute are
    /// ignored, and no client name/group is invented from the MAC alone.
    ///
    /// This only identifies hosts on the same L2 segment as the resolver. The
    /// operator-configured IP/CIDR/secret chain and verified RouterOS leases
    /// keep their existing precedence over the ARP MAC.
    #[serde(default)]
    pub trust_arp: bool,
}

/// Optional `[integrations]` section: RouterOS DHCP lease sync and curated
/// runtime-updatable list categories.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IntegrationsConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mikrotik: Option<crate::routeros::RouterOsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lists: Option<crate::runtime_lists::ListCategoriesConfig>,
}

fn default_group() -> String {
    "default".to_string()
}

fn default_true() -> bool {
    true
}

/// A specific client configuration entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientEntryConfig {
    pub name: String,
    #[serde(default)]
    pub ids: Vec<String>,
    #[serde(default = "default_group")]
    pub group: String,
    #[serde(default)]
    pub ignore_query_log: bool,
    #[serde(default)]
    pub ignore_stats: bool,
    #[serde(default = "default_true")]
    pub use_global_upstreams: bool,
    #[serde(default)]
    pub upstreams: Option<Vec<String>>,
    /// Optional per-client upstream weights for the scoped `upstreams` list.
    ///
    /// Keys are exact upstream target strings from this entry's `upstreams`
    /// list; values are `1`–`100`. An explicit entry wins, otherwise the
    /// matching global `upstream.servers` weight is inherited, otherwise the
    /// weight is the default `1`. Absent/empty means no explicit weights.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub upstream_weights: BTreeMap<String, u32>,
    #[serde(default)]
    pub trusted: bool,
}

/// A policy group configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientGroupConfig {
    /// Free-form operator note; informational only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_true")]
    pub filtering: bool,
    #[serde(default)]
    pub lists: Vec<String>,
    #[serde(default)]
    pub custom_rules: Vec<String>,
    #[serde(default)]
    pub safe_search: bool,
    #[serde(default)]
    pub safe_search_youtube: Option<YouTubeSafeSearchMode>,
    #[serde(default)]
    pub parental: bool,
    #[serde(default)]
    pub parental_categories: Vec<String>,
    #[serde(default)]
    pub schedule_enabled: bool,
    #[serde(default)]
    pub schedule: Option<Schedule>,
    #[serde(default)]
    pub blocked_services: Vec<BlockedServiceConfig>,
}

impl Default for ClientGroupConfig {
    fn default() -> Self {
        Self {
            description: None,
            filtering: true,
            lists: Vec::new(),
            custom_rules: Vec::new(),
            safe_search: false,
            safe_search_youtube: None,
            parental: false,
            parental_categories: Vec::new(),
            schedule_enabled: false,
            schedule: None,
            blocked_services: Vec::new(),
        }
    }
}

/// Blocked service specification with optional cron schedule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedServiceConfig {
    pub service: String,
    #[serde(default)]
    pub schedule: Option<Schedule>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_section_9_1_toml() {
        let toml_str = r#"
[[entries]]
name = "Jane's Phone"
ids = ["192.168.1.20", "janes-phone", "AA:BB:CC:DD:EE:FF"]
group = "kids"
ignore_query_log = false
use_global_upstreams = true

[groups.kids]
lists = ["OISD", "StevenBlack", "school-list"]
custom_rules = ["||fortnite.com^$important"]
safe_search = true
parental = true
schedule_enabled = true
schedule = "0 0 15-21 * * MON-FRI"

[[groups.kids.blocked_services]]
service = "tiktok"
schedule = "0 0 15-21 * * MON-FRI"
"#;

        let cfg: ClientsConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.entries.len(), 1);
        assert_eq!(cfg.entries[0].name, "Jane's Phone");
        assert_eq!(cfg.entries[0].group, "kids");
        assert_eq!(cfg.entries[0].ids.len(), 3);

        let kids_group = cfg.groups.get("kids").unwrap();
        assert_eq!(kids_group.lists, vec!["OISD", "StevenBlack", "school-list"]);
        assert!(kids_group.safe_search);
        assert!(kids_group.parental);
        assert!(kids_group.schedule_enabled);
        assert_eq!(kids_group.blocked_services.len(), 1);
        assert_eq!(kids_group.blocked_services[0].service, "tiktok");
    }

    #[test]
    fn test_client_id_secrets_and_routeros_trust_default_off() {
        let toml_str = r#"
            client_id_secrets = { "Jane's Phone" = "jane-shared-secret" }
            trust_routeros_lease_names = true

            [[entries]]
            name = "Jane's Phone"
            ids = ["192.168.1.20"]
        "#;
        let cfg: ClientsConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(
            cfg.client_id_secrets
                .get("Jane's Phone")
                .map(String::as_str),
            Some("jane-shared-secret")
        );
        assert!(cfg.trust_routeros_lease_names);

        // Both settings are opt-in: absent means path/SNI identity off and
        // RouterOS lease names untrusted.
        let defaults: ClientsConfig = toml::from_str("").unwrap();
        assert!(
            defaults.client_id_secrets.is_empty(),
            "default config must not define client id secrets: {:?}",
            defaults.client_id_secrets
        );
        assert!(!defaults.trust_routeros_lease_names);
        assert!(!defaults.trust_arp);
    }

    #[test]
    fn test_typed_serialization_omits_acl_defaults() {
        // Typed writers (client API, UI, HA apply) must not materialize the
        // compatibility defaults. Only migration/the wizard writes them.
        let defaults = ClientsConfig::default();
        let rendered = toml::to_string(&defaults).expect("serialize defaults");
        assert!(!rendered.contains("default_policy"), "{rendered}");
        assert!(!rendered.contains("[acl]"), "{rendered}");
        assert!(!rendered.contains("allow_entry_ids"), "{rendered}");
        assert!(!rendered.contains("deny_response"), "{rendered}");
        assert_eq!(
            toml::from_str::<ClientsConfig>(&rendered).unwrap(),
            defaults
        );

        let mut with_allow = ClientsConfig::default();
        with_allow.acl.allow = vec!["192.0.2.0/24".to_string()];
        let rendered = toml::to_string(&with_allow).expect("serialize allow");
        assert!(!rendered.contains("default_policy"), "{rendered}");
        assert!(rendered.contains("192.0.2.0/24"), "{rendered}");
        assert!(!rendered.contains("allow_entry_ids"), "{rendered}");
        assert!(!rendered.contains("deny_response"), "{rendered}");
        assert_eq!(
            toml::from_str::<ClientsConfig>(&rendered).unwrap(),
            with_allow
        );

        let explicit_deny = ClientsConfig {
            default_policy: AclDefaultPolicy::Deny,
            acl: ClientAclConfig {
                allow_entry_ids: true,
                deny_response: AclDenyResponse::Drop,
                ..Default::default()
            },
            ..ClientsConfig::default()
        };
        let rendered = toml::to_string(&explicit_deny).expect("serialize explicit ACL");
        assert!(rendered.contains("default_policy = \"deny\""), "{rendered}");
        assert!(rendered.contains("allow_entry_ids = true"), "{rendered}");
        assert!(rendered.contains("deny_response = \"drop\""), "{rendered}");
    }

    #[test]
    fn test_trust_arp_is_opt_in_and_defaults_off() {
        let defaults: ClientsConfig = toml::from_str("").unwrap();
        assert!(
            !defaults.trust_arp,
            "ARP MAC identity must stay opt-in by default"
        );

        let cfg: ClientsConfig = toml::from_str("trust_arp = true\n").unwrap();
        assert!(cfg.trust_arp);

        let explicit_off: ClientsConfig = toml::from_str("trust_arp = false\n").unwrap();
        assert!(!explicit_off.trust_arp);
    }
}
