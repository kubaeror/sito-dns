# Configuration Reference

This document is the exhaustive configuration reference for **sito v2.0.1**
(the 2.0.1 patch tree; the workspace version is `2.0.1`). The configuration
schema is unchanged from 2.0.0.

> **Config v2 is frozen at WP-1.3.** `config_version = 2` is the default and
> the only version accepted by startup, `check-config`, API writes, restore and
> HA apply. A `config_version = 1` document is rejected with a migration hint;
> run `sito config migrate --from v1 --to v2 --backup`. Unknown keys/tables are
> errors. See [`docs/config-v2.md`](config-v2.md) for the schema freeze,
> unknown-key policy, restart-only matrix and migration report.

`sito` is configured using a single TOML file (default path: `/etc/sito/config.toml` or specified via `--config <path>`). Environment-variable configuration overrides are **not supported**; all settings come from the TOML file. HA secret placeholders (`${SECRET:name}`) resolve from the `DNSD_SECRET_<name>` environment variable, then a bare `<name>` environment variable; there is no on-disk local secret store, and a placeholder that cannot be resolved rejects the whole pushed configuration.

> [!NOTE]
> The tables below are validated against the Rust config structs in CI (`scripts/check_config_reference.py`): top-level and nested array/map structs, types, defaults, required fields, the legacy raw-section key allowlists and the checked-in v1→v2 map. Adding a setting without documenting it, or documenting a default/type that drifts from the struct, fails the build. Regression fixtures for the checker live in `scripts/test_check_config_reference.py`.
>
> Configuration persistence round-trips modeled fields via the `Config` schema. Unknown keys are rejected at load time (startup, `check-config`, API writes, restore and HA apply); comments are not preserved when the web console or API saves the file. The upgrade path and unknown-key migration flag are in [`docs/2.0-migration.md`](2.0-migration.md) and [`docs/config-v2.md`](config-v2.md).

---

## 1. Top-Level Options

| Key | Type | Default | Description |
|---|---|---|---|
| `config_version` | integer | `2` | Configuration schema version. A file must set `2` explicitly; an omitted key was valid in 1.9 and is treated as v1. Only version `2` is accepted; a v1/unversioned document is rejected with a pointer to `sito config migrate --from v1 --to v2 --backup`. The v2 schema is frozen at WP-1.3: later additions must be optional fields with defaults or a v2.1 migration. |

---

## 2. `[server]` — System and Runtime

```toml
[server]
role = "master"                        # "master" | "slave"
instance_name = "sito-main"            # Unique identifier in cluster
data_dir = "/var/lib/sito"             # Base path for database, caches, and state
log_level = "info"                     # "trace" | "debug" | "info" | "warn" | "error"
log_format = "json"                    # "pretty" | "json"
update_require_signature = true        # require cosign-verified release signatures for self-update
```

| Key | Type | Default | Description |
|---|---|---|---|
| `role` | string | `"master"` | HA cluster role: `"master"` (reads/writes, replicates state) or `"slave"` (read-only replica). |
| `instance_name` | string | `"sito-main"` | Name of this server instance, reported in metrics and logs. |
| `data_dir` | string | `"/var/lib/sito"` | Directory where the persistent SQLite DB (`stats.db`), list caches, TLS state, user credentials (`users.toml`, 0600), the TOTP encryption key (`totp.key`, 0600), and the DNSSEC chain cache (`dnssec-chain-cache.toml`, 0600) are stored. |
| `log_level` | string | `"info"` | Logging verbosity: `"trace"`, `"debug"`, `"info"`, `"warn"`, or `"error"`. |
| `log_format` | string | `"json"` | Formatting for stdout logs: `"pretty"` (human readable with colors) or `"json"` (structured). |
| `update_require_signature` | boolean | `true` | When `true`, in-app updates and `sito update` require a valid cosign signature (`.sig`/`.pem` assets). A signature that is present is always verified even when this is `false`; when `true`, a missing signature or missing `cosign` binary aborts the update. Set to `false` only if you intentionally accept same-origin SHA-256-only integrity. |

---

## 3. `[dns]` — Listener Protocols and Sockets

```toml
[dns]
bind = ["0.0.0.0", "::"]
port = 53
dot_port = 853
doh_port = 443
doq_port = 0
doh3_port = 443
doh_dedicated_hostname = "dns.example.com"
dot_padding = false
edns_udp_size = 1232
rate_limit_per_ip = 20
max_tcp_connections = 256
allow_plaintext_doh = false
# Deprecated alias: [dns.tls] accepts the same cert/key/sni_certs fields as
# [tls] and takes precedence when both are present. Prefer [tls] for new configs.
# [dns.tls]
# cert = "/etc/sito/cert.pem"
# key = "/etc/sito/key.pem"
```

| Key | Type | Default | Description |
|---|---|---|---|
| `bind` | array of IP addresses | `["0.0.0.0", "::"]` | IP addresses to bind listeners on. |
| `port` | integer | `53` | Standard UDP and TCP DNS listener port (must be greater than 0). |
| `dot_port` | integer | `853` | DNS-over-TLS (DoT) listener port. `0` disables DoT. |
| `doh_port` | integer | `443` | DNS-over-HTTPS (DoH, HTTP/1.1 and HTTP/2) port. `0` disables DoH. |
| `doq_port` | integer | `0` | DNS-over-QUIC (DoQ) UDP port. `0` (default) disables DoQ; set `853` only when it does not conflict with DoT. |
| `doh3_port` | integer | `443` | DNS-over-HTTP/3 (DoH3) UDP port. `0` disables DoH3. |
| `doh_dedicated_hostname` | string | `""` | When set, DoH/DoH3 requests whose Host/authority does not match are rejected with `421 Misdirected Request`. Empty allows any hostname. |
| `dot_padding` | boolean | `false` | RFC 7830/8467 padding on DoT responses to mitigate traffic analysis. |
| `tls` | table | `None` | Top-level `[tls]` is the canonical config v2 table. `[dns.tls]` is a deprecated v1 alias that still takes precedence when both are present (v1 behavior); migration moves it to `[tls]`. Changing either table requires a restart. |
| `edns_udp_size` | integer | `1232` | Maximum EDNS0 UDP buffer size (1232 bytes prevents IPv6 fragmentation). |
| `rate_limit_per_ip` | integer | `20` | Maximum queries per second allowed from an individual source prefix (`0` disables rate limiting; maximum `1000000`). IPv4 budgets are keyed per `/24` and IPv6 per `/64`. |
| `max_tcp_connections` | integer | `256` | Maximum concurrent TCP, DoT, DoH, DoQ, and DoH3 client connections. Each source address is additionally capped at 16 concurrent connections, and long-lived connections are closed after a 300-second lifetime (DoT also honours its query/idle caps). |
| `allow_plaintext_doh` | boolean | `false` | Allow binding the plaintext DoH listener on non-loopback addresses. When `false`, plaintext DoH is restricted to loopback. |

> [!WARNING]
> `dns.bind` defaults to `["0.0.0.0", "::"]`. The ADR-0011 source-address ACL is
> available in 2.0, but its typed default is `clients.default_policy = "allow"`
> so upgrades preserve existing behavior. Only a fresh install that completes
> the first-boot wizard starts with default deny. A wildcard bind with no DNS client allow-list
> (the default allow policy) accepts recursive queries from any source that can
> reach the host; `rate_limit_per_ip` only limits rate, it does not authorize
> clients. Keep the DNS ports behind a host firewall (defense in depth) and
> configure `[clients.acl]` deliberately. The server emits a startup warning
> when a wildcard DNS bind is exposed without an effective deny ACL.

---

## 4. `[dns.cache]` — Caching Layer

```toml
[dns.cache]
enabled = true
size_mb = 64
min_ttl = 60
max_ttl = 86400
negative_ttl_max = 3600
prefetch = true
serve_stale_hours = 12
```

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Enables or disables in-memory caching. |
| `size_mb` | integer | `64` | Memory allocation ceiling for the cache in megabytes. |
| `min_ttl` | integer | `60` | Minimum TTL (seconds) for unvalidated cached answers (overrides smaller upstream TTLs). DNSSEC-validated (`Secure`) answers keep the smaller authenticated TTL/RRSIG validity, so this floor can never extend their lifetime; Secure negative answers are also capped by the NSEC/NSEC3 denial proof TTL. |
| `max_ttl` | integer | `86400` | Maximum TTL (seconds) to assign to cached answers (caps excessively high upstream TTLs). |
| `negative_ttl_max` | integer | `3600` | Maximum TTL (seconds) for negative caching (NXDOMAIN / NODATA). |
| `prefetch` | boolean | `true` | When `true`, automatically re-resolves frequently requested domains before TTL expires. |
| `serve_stale_hours` | integer | `12` | Hours to serve expired cache records as fallback when upstreams are unreachable. Stale answers are served with all DNSSEC records removed and AD=0; while DNSSEC validation is active, entries cached without validation (`Unchecked`), with an inconclusive result (`Indeterminate`) or as a fail-closed `Bogus` SERVFAIL are not served. |

> [!NOTE]
> **A TTL-only live apply keeps warm entries.** A live config apply that changes
> only `min_ttl`/`max_ttl`/`negative_ttl_max`/`serve_stale_hours` and/or
> `size_mb` publishes the new policy atomically and re-clamps each existing
> entry lazily on its next access; it advances a separate TTL epoch but not the
> DNSSEC/filter policy epoch. Entry eviction is likewise lazy (on the next
> access), not synchronous with the apply.
> New inserts use the new policy immediately, a lowered ceiling never
> over-serves, a raised `min_ttl` never extends Secure entries, and a `size_mb`
> change still resizes the cache. Filter-list, DNSSEC and non-TTL cache-policy
> changes (for example `enabled`/`prefetch`) still advance the policy epoch and
> make old entries unservable immediately. Direct `DnsCache` users keep the
> eager re-clamp in `DnsCache::update_config`. See
> [migration §10.2](2.0-migration.md#102-ttl-only-cache-applies-keep-warm-entries-b8).

---

## 5. `[dns.dnssec]` — DNSSEC Validation

```toml
[dns.dnssec]
mode = "validate"
validate = true
ntp = ["local.internal"]
```

| Key | Type | Default | Description |
|---|---|---|---|
| `mode` | string | `"validate"` | Validation mode. Accepted: `"validate"`/`"strict"` (bogus = SERVFAIL), `"log_only"`/`"log-only"`/`"permissive"` (log and clear AD), `"off"`/`"disabled"`. |
| `validate` | boolean | `true` | Enable DNSSEC processing. Validation walks DS/DNSKEY links present in the response and, when the chain is incomplete, resolves the missing DNSKEY/DS records through the configured upstreams (bounded per-query fetch budget). Cryptographic verification is bounded per response (256 RRSIG checks, at most 8 candidate keys per signature). NSEC/NSEC3 denial proofs are enumerated; NSEC3 records above 150 iterations are ignored (RFC 9276) and opt-out NXDOMAIN answers are treated as insecure. |
| `ntp` | array of strings | `[]` | Negative Trust Anchors: domains exempt from DNSSEC validation (RFC 7646). Alias retained for compatibility; `nta` is the preferred key. |
| `nta` | array of strings | `[]` | Negative Trust Anchors: domains exempt from DNSSEC validation (RFC 7646). |
| `trust_anchors` | array of strings | `[]` | Additional trust anchors used as the top of the DS/DNSKEY chain (DS or DNSKEY records in zone-file/hex form). The built-in root anchors are always present; an empty list means no *configured* anchors are added. Entries extend the built-in set rather than replacing it. |

---

## 6. `[tls]` and `[acme]` — Certificates and Encryption

```toml
[tls]
cert = "/etc/sito/cert.pem"
key = "/etc/sito/key.pem"

[[tls.sni_certs]]
domain = "*.example.com"
cert = "/etc/sito/wildcard_cert.pem"
key = "/etc/sito/wildcard_key.pem"

[acme]
enabled = false
email = "admin@example.com"
domains = ["dns.example.com"]
staging = false
allow_bootstrap_cert = false
```

| Key | Type | Default | Description |
|---|---|---|---|
| `tls.cert` | string | `None` | Path to PEM-encoded certificate chain for DoT, DoH, DoQ and DoH3. It does **not** secure the admin Web UI, which is plain HTTP behind your reverse proxy/SSH tunnel. |
| `tls.key` | string | `None` | Path to PEM-encoded unencrypted PKCS#8 or RSA/EC private key. |
| `tls.sni_certs` | array of tables | `[]` | Additional certificate/key pairs mapped to specific SNI hostnames. `sni_certs[].domain` is normalized and must be unique. |
| `acme.enabled` | boolean | `false` | Enables automated certificate issuance via Let's Encrypt / ACME. |
| `acme.email` | string | `None` | Contact email address for ACME registration. |
| `acme.domains` | array of strings | `[]` | Domain names for ACME TLS-ALPN-01 / HTTP-01 certificates. TLS-ALPN-01 is selected only when a DoH listener is actually bound on TCP 443; otherwise HTTP-01 is used when its listener binds. |
| `acme.staging` | boolean | `false` | When `true`, uses Let's Encrypt Staging API to avoid rate limits during testing. |
| `acme.cache_dir` | string | `None` | Directory used to persist ACME account keys and certificates (defaults to `<data_dir>/acme`). |
| `acme.http_port` | integer | `80` | Port for the dedicated ACME HTTP-01 challenge listener. |
| `acme.allow_bootstrap_cert` | boolean | `false` | Serve a short-lived self-signed certificate on encrypted listeners while the first ACME certificate is being issued. When `false` (default), DoT/DoH/DoQ/DoH3 stay disabled until a trusted certificate exists. |

### `[[tls.sni_certs]]` entries

| Key | Type | Default | Description |
|---|---|---|---|
| `sni_certs.domain` | string | required | SNI hostname this certificate pair serves. Normalized and required to be unique across the array. |
| `sni_certs.cert` | string | required | Path to the PEM certificate chain for this SNI hostname. |
| `sni_certs.key` | string | required | Path to the PEM private key for this SNI hostname. |

> [!NOTE]
> `[dns.tls]` (cert/key/sni_certs) and the legacy `[web] acme_enabled`,
> `acme_email`, `acme_domains`, `acme_staging`, `acme_cache_dir` keys are
> accepted as **deprecated aliases** for the 2.0 line. They take precedence
> exactly as they did in 1.9; `sito config migrate` rewrites them to typed
> `[tls]`/`[acme]`. New configuration must use the typed sections.

---

## 7. `[upstream]` — Forwarding and Upstream Resolvers

```toml
[upstream]
servers = [
    "tls://dns.quad9.net",
    "https://cloudflare-dns.com/dns-query",
    "quic://dns.adguard-dns.com",
    "udp://1.1.1.1:53"
]
bootstrap = ["9.9.9.9", "1.1.1.1"]
strategy = "load_balance"              # "parallel" | "failover" | "load_balance"
timeout_ms = 5000
probe_domain = "example.com"
pool_size = 4
# Optional, index-aligned with `servers`; default 1 for every server.
# Values are 1..=100 and only affect the load_balance strategy.
weights = [3, 1, 1, 1]
# false (default): hostname-configured upstreams must resolve to public
# addresses. IP literals are always accepted as an explicit choice.
allow_private_targets = false

[[upstream.per_domain]]
domains = ["*.lan", "168.192.in-addr.arpa"]
servers = ["udp://192.168.1.1:53"]
```

| Key | Type | Default | Description |
|---|---|---|---|
| `servers` | array of strings | `["1.1.1.1", "1.0.0.1"]` | Upstream resolvers. Schemes: `udp://` or `host:port` (UDP with TCP fallback), `tls://` (DoT), `https://host[:port][/path]` (DoH, RFC 8484 with GET fallback; a bare `https://host` uses `/dns-query`), `quic://host[:port]` (DoQ, RFC 9250, default port 853). Scheme names are case-insensitive. Only `https://` and `quic://` accept a URL path; `udp://`, `tls://` and bare `host:port` targets reject one instead of validating and then failing at startup. |
| `weights` | array of integers | `[]` | Optional load-balancing weights for the **global** `servers` list, index-aligned with it; an absent list means weight `1` for every server. A non-empty list must have exactly one entry per server, each in `1`–`100`; `0` is rejected rather than silently disabling the server (health checks alone decide eligibility). Weights affect only `strategy = "load_balance"`: the first candidate is chosen with probability proportional to its weight, and a failed pick falls through to the remaining candidates in configuration order inside the same deadline. `failover` keeps its configured order, `parallel` races every eligible candidate, and no weight can bypass health, DNSSEC, EDNS or timeout handling. Per-client scopes (`clients.entries[].upstreams`) resolve their own weights with explicit `entries.upstream_weights` first, then a matching server name in this list, then `1`; per-domain rules use their own `per_domain.weights`. An absent list is omitted from the persisted document (the UI also drops a list it normalizes back to all `1`), so default configurations remain byte-identical. |
| `bootstrap` | array of IP addresses | `["9.9.9.9", "149.112.112.112"]` | Plain IP addresses used to bootstrap resolution of encrypted upstream domain names. Bootstrap and health-probe queries set RD=1. Required whenever a target is a hostname: an empty list is rejected if any `servers`/`per_domain.servers` entry needs resolving. IP-literal targets can run with an empty list. Each answer is sorted/deduplicated and capped at 16 resolved candidates so a hostile or misconfigured zone cannot create an unbounded candidate set. |
| `strategy` | string | `"failover"` | Forwarding strategy: `"parallel"` (fastest answer wins), `"failover"` (sequential fallback), or `"load_balance"`. |
| `timeout_ms` | integer | `5000` | Overall per-query budget in milliseconds, shared across failover/load-balance retries (each sequential attempt gets an equal share of the remaining budget; parallel races use the full budget). Must be `1`–`60000`; larger values are rejected so one stalled upstream cannot hold the query pipeline indefinitely. |
| `probe_domain` | string | `"example.com"` | Test domain used for periodic health-checking of upstreams. |
| `ecs` | string | `"off"` | EDNS Client Subnet policy: `"off"` strips client ECS before forwarding and deduplicates cache keys; `"forward"` forwards ECS after clamping IPv4 to /24 and IPv6 to /56 (zero source prefixes dropped). Forwarding can improve CDN locality but discloses a coarse client-location hint and splits cache entries by subnet. |
| `pool_size` | integer | `4` | Number of persistent TCP/TLS connections maintained per upstream endpoint. Must be `1`–`64`; each pooled connection is a live socket, so larger values are rejected. |
| `allow_private_targets` | boolean | `false` | Allow hostname-configured upstreams to resolve to private/loopback/link-local/reserved addresses. Disabled by default so a compromised or spoofed bootstrap cannot redirect an upstream into the local network or cloud metadata. Bootstrap answers are checked for IPv4-mapped, NAT64, 6to4 and Teredo embeddings of denied addresses, and a denied-only answer is not cached. IP literals in `servers` (and `per_domain.servers`) are the intentional allowlist path: an explicit literal is always accepted, because it is an operator choice rather than a bootstrap answer. This is a config-file-only key: the REST/UI upstream update preserves the current value rather than accepting it in the DTO. |
| `per_domain` | array of tables | `[]` | Domain-specific upstream forwarder rules (e.g., routing LAN domains to internal router). Exposed by `GET`/`PUT /api/v2/upstream` (`UpstreamConfigDto.per_domain`) and editable on the upstreams page; omitting the REST field preserves the stored rules, while `[]` clears them. |

> **Outbound EDNS privacy.** Client-supplied EDNS options `COOKIE`, `NSID`,
> `Padding`, `DAU`, `DHU` and `N3U` are always stripped before a query is
> forwarded: they are scoped to the client-to-resolver hop and must not leak
> upstream. The client's DO bit and the configured EDNS payload behaviour are
> preserved, and ECS is governed solely by `upstream.ecs` (`off` strips it,
> `forward` clamps and zeroes it). Stripping client options does not change
> response shaping.

### `[[upstream.per_domain]]` entries

| Key | Type | Default | Description |
|---|---|---|---|
| `per_domain.domains` | array of strings | required | Domain suffixes served by this rule. Each value uses the runtime's exact normalization: lowercase, strip leading wildcard/dot markers and trailing dots, then IDNA-to-punycode with UTS46 dot equivalents (`。`, `．`). Raw IDN, `*.suffix`, leading-dot suffixes and repeated/trailing dots are accepted; empty labels, invalid IDNA, internal wildcards and wildcard-only entries are rejected with `upstream.per_domain[i].domains[j]`. |
| `per_domain.servers` | array of strings | required | Upstream targets for the matching domains. Same syntax and SSRF rules as `upstream.servers`. |
| `per_domain.weights` | array of integers | `[]` | Optional weights for this rule, index-aligned with `per_domain.servers` and using the same `1`–`100` bounds and `load_balance` semantics as `upstream.weights`. The REST DTO and the per-domain editor expose the list as `weights`; on update an omitted field preserves the stored weights when the server list stays at the same index (a domains-only edit keeps them), an explicit `[]` clears them, and a new/changed server list without weights uses the default `1`. The UI drops a list it normalizes back to all `1` so default documents stay minimal. |

---

## 8. `[filtering]` — Ad & Malware Blocking Engine

```toml
[filtering]
enabled = true
refresh_interval_hours = 24
blocking_mode = "zero_ip"              # "zero_ip" | "nxdomain" | "refused" | "null_rdata" | "custom_ip:x.x.x.x"
blocking_ttl = 10
cname_cloaking = true
fail_closed = true
anti_doh_bypass = "block_all"          # "off" | "block_all" | "block_except_trusted"
regex_compile_budget_ms = 250          # optional; abort slow regex compilation
custom_rules = [
    "||badtracker.com^",
    "@@||allowed-service.com^"
]

[[filtering.lists]]
name = "OISD Big"
url = "https://big.oisd.nl"
enabled = true
```

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `true` | Master toggle for blocklist filtering and custom rules. |
| `refresh_interval_hours` | integer | `24` | Default interval between automated subscription list re-downloads. Must be greater than 0 and at most 8760 (one year); larger values are rejected. |
| `blocking_mode` | string | `"zero_ip"` | DNS answer returned for blocked domains: `"zero_ip"` (`0.0.0.0` / `::`), `"nxdomain"`, `"refused"`, `"null_rdata"`, or `"custom_ip:<ip>"`. |
| `blocking_ttl` | integer | `10` | TTL in seconds returned on blocked responses (low TTL allows rapid unblocking). |
| `cname_cloaking` | boolean | `true` | Follow CNAME chains upstream and apply filter rules against intermediate canonical names. |
| `fail_closed` | boolean | `true` | Answer SERVFAIL while filtering is enabled but no rule snapshot has ever loaded (e.g. every list failed at boot), instead of silently allowing traffic. |
| `anti_doh_bypass` | string | `"off"` | Block known public DoH/DoT resolvers to enforce network-wide filtering: `"off"`, `"block_all"`, or `"block_except_trusted"`. |
| `max_rules` | integer | `2000000` | Hard cap on the total parsed rules (all lists plus custom rules). A reload above the cap is rejected and the previous snapshot is retained (or the engine stays fail-closed when nothing loaded yet). |
| `max_list_bytes` | integer | `67108864` | Hard cap in bytes for each downloaded subscription list and its disk-cache read, enforced before the body is buffered. Must be greater than 0. Lowering it invalidates larger cached lists. After a restart (or when no previous snapshot exists), an invalidated larger cache with `fail_closed = true` and no network answers SERVFAIL until a fetch under the new cap succeeds; a live reload keeps the previous snapshot and records the list in `failed_lists`. |
| `allow_empty_list` | boolean | `false` | Accept an empty list body or a list that parses to zero rules. By default such a response is rejected, the previous snapshot is retained, and the list is marked failed so a broken CDN error page or compromised source cannot silently remove all protection. |
| `regex_compile_budget_ms` | integer | unset | Optional wall-clock budget for compiling regex/wildcard rules. When a reload exceeds it, compilation is aborted and the previous snapshot is retained; the failure is reported through `last_error` and `last_compile_ms`. Unset disables the budget; `0` is rejected. |
| `custom_rules` | array of strings | `[]` | In-line custom ABP / AdGuard filter rules. |
| `lists` | array of tables | `[]` | Subscription lists to download and compile. Schemes: `http://`, `https://`, `file://`. Global `refresh_interval_hours` controls update frequency unless a list sets `refresh_hours`. |

### `[[filtering.lists]]` entries

| Key | Type | Default | Description |
|---|---|---|---|
| `lists.name` | string | required | Unique list name shown in status, API and UI. |
| `lists.url` | string | required | Source URL (`http://`, `https://` or `file://`). |
| `lists.enabled` | boolean | `true` | Download and compile this list. |
| `lists.refresh_hours` | integer | `None` | Per-list refresh interval in hours. When unset, `filtering.refresh_interval_hours` is used. Must be greater than 0 and at most 8760 (one year) when set. |

The Filtering page can add these entries from the embedded HostlistsRegistry
catalog or from a custom URL. Catalog selection writes the same
`[[filtering.lists]]` name/URL/enabled fields from release-bound metadata; the
catalog itself is never fetched at runtime, and its list bodies download
through the normal subscription path. See [Embedded catalog](catalog.md).

---

## 9. `[clients]` — Client Identification & Policies

```toml
[clients]

[[clients.entries]]
name = "kids-tablet"
ids = ["192.168.1.55", "tablet.dns.example.com", "dc:a6:32:11:22:33"]
group = "kids"
ignore_query_log = false
trusted = false

[clients.groups.kids]
description = "Kids devices (parental policy)"
filtering = true
lists = ["OISD"]
custom_rules = ["||fortnite.com^$important"]
safe_search = true
parental = true
parental_categories = ["adult", "gambling"]
schedule_enabled = true
schedule = "0 0 15-21 * * MON-FRI"

[[clients.groups.kids.blocked_services]]
service = "tiktok"
schedule = "0 0 15-21 * * MON-FRI"

# Shared secrets for DoH path / DoT SNI identification. Keys are entry names.
[clients.client_id_secrets]
"kids-tablet" = "change-me-shared-secret"
```

| Key | Type | Default | Description |
|---|---|---|---|
| `entries` | array of tables | `[]` | Client definitions mapping IP addresses, plus shared-secret DoT SNI / DoH path identifiers and MAC addresses, to groups. Available entry keys: `name`, `ids`, `group`, `ignore_query_log`, `ignore_stats` (skip Prometheus counters), `use_global_upstreams`, `upstreams` (when `use_global_upstreams = false`, the client resolves through these servers only and its answers bypass the shared cache), `trusted`. Display names and `ids` never authenticate a client on their own. |
| `groups` | table (map of name → group) | `{}` | Policy groups keyed by group name, e.g. `[clients.groups.kids]`, with optional `[[clients.groups.<name>.blocked_services]]` entries. Group fields: description (optional operator note), filtering, lists, custom_rules, safe_search, safe_search_youtube, parental, parental_categories, schedule_enabled, schedule, blocked_services. |
| `client_id_secrets` | table (map of entry name → secret) | `{}` | Shared secrets accepted as the first DoT SNI label (`<secret>.dns.example.com`) or the DoH path segment (`/dns-query/<secret>`). Empty disables path/SNI identification. |
| `trust_routeros_lease_names` | boolean | `false` | Trust RouterOS DHCP lease host names/comments for client identification. Off by default because lease data is client-controlled. |
| `trust_arp` | boolean | `false` | Trust the MAC address the local ARP table reports for a query's source IP as client identity, even when no `[[clients.entries]]` lists that MAC. Only the MAC is used: ARP hostnames and other attributes are ignored, and no client name/group is invented. Identity from this setting may match `$client` MAC rules and rewrite `exception_clients`. IP/CIDR, configured secrets and verified RouterOS leases keep precedence. Only hosts on the resolver's L2 segment can be identified this way. |
| `timezone` | string | `"local"` | Timezone used to evaluate client schedules and time-of-day rules. `"local"`/`"system"` resolves the host zone at runtime, so DST transitions and skipped/repeated wall-clock times follow the host platform. `"UTC"` and fixed offsets (`"+02:00"`, `"-05:30"`, `"+0530"`, `"UTC+2"`) are accepted and never shift for DST. IANA names (e.g. `"Europe/Warsaw"`) are not supported (no tzdb dependency); deployments that need a stable clock should set `"UTC"` or a fixed offset explicitly. |
| `default_policy` | string (`"allow"` or `"deny"`) | `"allow"` | Source-address admission when no deny rule, no explicit allow rule and (only when enabled) no client-entry IP/CIDR matches. The compatibility default is `"allow"`, so upgrades, hand-written configs and omitted keys behave exactly as before. Only the first-boot wizard writes `"deny"` automatically. Validation rejects any other value and names the key. This is admission only; it does not replace `clients.groups.default` or `filtering.fail_closed`. |
| `acl` | table | `{}` (inert under allow) | `[clients.acl]` source-address admission rules. See [`[clients.acl]`](#clientsacl--dns-client-admission). |

### `[clients.acl]` — DNS client admission

The ACL applies to every DNS listener (UDP/53, TCP/53, DoT, DoH HTTP/1.1+HTTP/2, DoH3, DoQ) at one
pipeline stage, before identity resolution and before cache, rewrites, filtering, DNSSEC or upstream
work. It is **not** applied to the admin UI/API, the HA replication listener, the witness listener,
outbound upstream traffic, or filter/ACME/update HTTP clients. It never admits on DoH path, SNI,
HTTP header, MAC/ARP or RouterOS lease identity: only the observed peer address is used.

```toml
[clients]
default_policy = "deny"

[clients.acl]
allow = ["127.0.0.1/32", "::1/128", "192.168.1.0/24"]
deny = ["192.168.1.128/25"]
allow_entry_ids = false
deny_response = "refused"
```

| Key | Type | Default | Description |
|---|---|---|---|
| `acl.allow` | array of strings | `[]` | IPv4/IPv6 addresses or CIDR blocks whose source addresses may use the DNS listeners. Bare addresses become `/32`/`/128`. Host bits are canonicalized on load. Exact duplicates after canonicalization are rejected. Capped at 1024 prefixes. |
| `acl.deny` | array of strings | `[]` | Addresses/CIDRs that are always denied. Deny is authoritative regardless of a more-specific allow or an opted-in client-entry CIDR. Exact duplicates and an exact allow/deny conflict are rejected. Capped at 1024 prefixes. |
| `acl.allow_entry_ids` | boolean | `false` | Opt in to treating static IP/CIDR values in `clients.entries[].ids` as allow rules. Off by default: entries are identity/policy, not admission. MAC, hostname, DoH path/SNI and secret ids never admit. An entry id of `0.0.0.0/0`/`::/0` loads but emits a prominent warning. |
| `acl.deny_response` | string (`"refused"` or `"drop"`) | `"refused"` | `"refused"` returns DNS RCODE 5 with the question echoed and no answer; `"drop"` sends no DNS response (DoH/DoH3 return HTTP 204). Any other value is a validation error naming the key. |

Admission order is fixed: **deny first** (authoritative), then explicit `allow`, then opted-in
client-entry IP/CIDR allow, then `default_policy`. Longest-prefix match is used only to report the
most specific same-action rule; it never lets a `/32` allow override a broader deny. IPv4 and IPv6
are independent families (`0.0.0.0/0` does not cover IPv6; `::/0` does not cover IPv4), and an
IPv4-mapped IPv6 source is evaluated with the IPv4 rules.

> [!IMPORTANT]
> **Lockout and loopback.** There is no implicit loopback exception. Under
> `default_policy = "deny"`, add `127.0.0.1/32` and `::1/128` (or the forwarding
> proxy's address) deliberately. The wizard always writes loopback; a
> hand-written deny config must do so itself. A deny policy with no allow rule
> outside loopback emits a startup warning, but it is not an error. Denied
> clients are absent from the detailed query log and the `unidentified_clients`
> list by design: use `sito_dns_acl_decisions_total`,
> `sito_dns_acl_matched_prefix_total`, `sito_dns_acl_dropped_total` and the
> sampled ACL log lines to discover them. The admin UI/API is never filtered, so
> an ACL mistake cannot lock out management.

> [!WARNING]
> The ACL is a **per observed source address** control, not a per-device control.
> A NAT gateway/router doing DNS forwarding, a local forwarder
> (dnsmasq/systemd-resolved/unbound/container DNS), and a reverse proxy in front
> of DoH all collapse every downstream client to one observed address. Admitting
> the gateway/proxy admits every client behind it; denying it denies all of them.
> DoH ignores `X-Forwarded-For` on purpose, and `web.trusted_proxies` is an
> admin-listener setting that is never consulted for DNS. Per-device admission
> requires network segmentation or a separate identity control.

> [!NOTE]
> `[clients.acl]` is shared configuration in HA (included in the sanitized
> bundle and shared-projection digest); `clients.client_id_secrets` remains
> node-local and is stripped. A master pushes one policy to every DNS-serving
> node, so a multi-site cluster must list every site's client CIDRs. A deny
> policy is supported only after every DNS-serving node runs an ACL-aware build;
> a mixed-version cluster must stay on `default_policy = "allow"`.

> Every `[[clients.entries]]` `group` must name an existing
> `[clients.groups.<name>]` table (or be omitted / `"default"`). An unknown
> group is a validation error, not a silent fallback to the default policy.

### `[[clients.entries]]` entries

| Key | Type | Default | Description |
|---|---|---|---|
| `entries.name` | string | required | Unique display name for the client; also the key used by `client_id_secrets`. |
| `entries.ids` | array of strings | `[]` | IP addresses, CIDRs, MAC addresses and shared-secret DoH path/DoT SNI labels that identify this client. A display name never authenticates a client. |
| `entries.group` | string | `"default"` | Policy group name the client belongs to. |
| `entries.ignore_query_log` | boolean | `false` | Exclude this client's queries from the detailed query log. |
| `entries.ignore_stats` | boolean | `false` | Exclude this client from Prometheus counters. |
| `entries.use_global_upstreams` | boolean | `true` | Resolve through `upstream.servers`. Set to `false` to use the per-client `upstreams` list only. |
| `entries.upstreams` | array of strings | `None` | Per-client upstream targets. Mandatory and non-empty when `use_global_upstreams = false`; config validation rejects a missing/empty list instead of falling back to the global upstreams. Answers bypass the shared cache. Weights resolve per target from `entries.upstream_weights`, then a matching name in the global `upstream.servers` list, then the default `1`. |
| `entries.upstream_weights` | table (upstream target → integer) | `None` | Optional per-client weights for the scoped `upstreams` list. Keys must exactly match a target in this entry's `upstreams` and use the same target-syntax rules (`upstream_target_host`); values are `1`–`100` and an unknown target, `0` or a value above `100` is rejected. Each target resolves deterministically: an explicit entry wins, otherwise the weight of the same server name in global `upstream.servers`/`upstream.weights` is inherited (an absent global list means `1`), otherwise `1`. An empty or absent table means no explicit weights. Weights only change `load_balance` first-pick probability; health, failover, parallel, DNSSEC, EDNS and timeout behavior are unchanged. Editable through `POST`/`PUT /api/v2/clients` (`upstream_weights`), config-file only in the web UI. |
| `entries.trusted` | boolean | `false` | Mark the client as trusted for policy decisions that distinguish trusted clients. |

### `[clients.groups.<name>]`

| Key | Type | Default | Description |
|---|---|---|---|
| `groups.description` | string | `None` | Optional operator note for the group. |
| `groups.filtering` | boolean | `true` | Apply filtering rules to members of this group. |
| `groups.lists` | array of strings | `[]` | Filter list names applied to this group in addition to global lists. |
| `groups.custom_rules` | array of strings | `[]` | Inline ABP/AdGuard rules applied only to this group. |
| `groups.safe_search` | boolean | `false` | Force safe-search resolution for group members. |
| `groups.safe_search_youtube` | string | `None` | YouTube safe-search mode when `safe_search` is enabled (`"strict"` or `"moderate"`; defaults to `"strict"` when unset). |
| `groups.parental` | boolean | `false` | Enable parental-category blocking for group members. |
| `groups.parental_categories` | array of strings | `[]` | Parental categories to block (for example `"adult"`, `"gambling"`). Unknown ids are rejected against the bundled parental registries during configuration validation. |
| `groups.schedule_enabled` | boolean | `false` | Enable the group's time-of-day schedule. When `true` without `schedule`, the group stays active at all times (it does not disable filtering). |
| `groups.schedule` | string | `None` | Cron-style schedule used only when `schedule_enabled = true`, evaluated in `clients.timezone`. Ranges do not wrap: split overnight windows into comma-separated ranges such as `0 22-23,0-6 * * *`. Reversed numeric ranges are rejected at configuration load; named day-of-week ranges (e.g. `FRI-MON`) are interpreted by `croner`. |
| `groups.blocked_services` | array of tables | `[]` | Service-specific block rules for members of this group. |

### `[[clients.groups.<name>.blocked_services]]`

| Key | Type | Default | Description |
|---|---|---|---|
| `groups.blocked_services.service` | string | required | Service identifier (`tiktok`, `youtube`, …) to block. Unknown ids are rejected against the bundled service registry during configuration validation. |
| `groups.blocked_services.schedule` | string | `None` | Optional cron-style schedule that limits when the service is blocked. |

> [!NOTE]
> Group and blocked-service schedules are evaluated lazily against the query
> timestamp. `schedule_enabled = true` without a `schedule` leaves the group
> always active (the same result as `schedule_enabled = false`); a `schedule`
> configured while `schedule_enabled = false` is ignored. Cron ranges do not
> wrap around, so an overnight window must be written as split ranges, for
> example `0 22-23,0-6 * * *`; a reversed numeric range such as `0 22-6 * * *`
> is rejected at configuration load with an error naming the field. Named
> day-of-week ranges are left to `croner`.

> [!NOTE]
> `parental_categories` and `blocked_services.service` are validated against the
> **bundled** parental/service registries at configuration-validation time (the
> same data startup uses). Service ids that only exist in a runtime-refreshed
> `[integrations.lists]` source are not accepted as client references yet.
>
> The bundled parental (`adult`, `gambling`) and service data is a **minimal
> built-in fallback**, not a maintained external dataset: it covers common
> providers only and is not continuously curated or security-reviewed. External
> curated data (licensed source, update pipeline, checksum/version manifest) is
> not shipped in 2.0; configure `[integrations.lists]` for broader coverage.
>
> Parental control is per group and **off by default**; `parental = true` alone
> blocks nothing until `parental_categories` names `adult` and/or `gambling`.
> The embedded catalog has no dedicated parental filter and nothing is enabled
> by the setup wizard. See the [parental controls guide](parental-controls.md)
> for an end-to-end kids-group example, category limits, audit steps and HA
> behaviour.

---

## 10. `[rewrites]` — Local DNS Records & Overrides

```toml
[rewrites]
auto_ptr = true   # opt-in; the section default is false (see note below)
ttl = 60

[[rewrites.entries]]
domain = "*.home.arpa"
type = "A"
answer = "192.168.1.10"
exception_clients = ["admin-laptop"]
```

| Key | Type | Default | Description |
|---|---|---|---|
| `auto_ptr` | boolean | `false` | Automatically synthesize reverse PTR records (`in-addr.arpa` / `ip6.arpa`) for local A/AAAA rewrites in RFC 1918 / ULA ranges. Opt-in. |
| `ttl` | integer | `60` | TTL for synthesized rewrite records. |
| `entries` | array of tables | `[]` | Local record rewrites (`domain`, `type` (`A`/`AAAA`/`CNAME`/`PTR`/`TXT`), `answer`, and optional `exception_clients`). A local `A`/`AAAA`/`PTR`/`TXT` owner is authoritative: a query for an unconfigured qtype returns NOERROR/NODATA without an upstream lookup, unless the client matches `exception_clients`, in which case the rewrite is bypassed and the query falls through to upstream instead. Stage 2 (local rewrites) runs before standard, parental and service blocking, so those block stages do not apply to locally owned qtypes. |

### `[[rewrites.entries]]` entries

| Key | Type | Default | Description |
|---|---|---|---|
| `entries.domain` | string | required | Domain or wildcard pattern to answer locally (`*.home.arpa`). Normalized as a domain. |
| `entries.type` | string | required | Record type: `"A"`, `"AAAA"`, `"CNAME"`, `"PTR"` or `"TXT"`. |
| `entries.answer` | string | required | Answer value for the record. |
| `entries.exception_clients` | array of strings | `[]` | Client names/groups/MACs that bypass the rewrite. Matching requires an authenticated identity; IP/CIDR matching still uses the query source. Names may contain spaces and apostrophes; leading/trailing whitespace is rejected, and names containing `/` are not supported (the value is treated as a CIDR attempt). |
| `entries.id` | string | `None` | Stable rewrite identifier preserved by the admin rewrite API and returned by `/api/v2/rewrites`. The DNS rewrite loader does not use it. If it is absent, the API synthesizes `legacy-<index>`; removing an existing id changes the identifier clients see. |

---

## 11. `[web]` & `[auth]` — Administration API and Web Interface

```toml
[web]
enabled = true
port = 8080
bind = "127.0.0.1"        # single IP address, not an array
metrics_auth = true
trusted_proxies = ["10.0.0.1", "192.168.1.10"]   # individual proxy IPs

[auth]
session_ttl_hours = 24
login_rate_limit = 5
session_persist = true          # persist sessions/tokens across restarts
token_default_ttl_days = 90     # 0 = API tokens never expire
token_max_ttl_days = 365        # 0 = no maximum per-token lifetime
api_rate_limit_per_minute = 600 # 0 = no per-account API ceiling
```

| Key | Type | Default | Description |
|---|---|---|---|
| `web.enabled` | boolean | `true` | Enable the web dashboard and REST API. |
| `web.port` | integer | `8080` | Port for the Web Dashboard and REST API (`/api/v2/`; must be ≥ 1). It may share a port with a DNS TCP listener only when the addresses cannot collide. DNS TCP `::` binds are v6-only (`IPV6_V6ONLY`), while the web `::` bind is dual-stack; a web `0.0.0.0`/specific IPv4 and a DNS `::` may share a port, but a web `::` conflicts with any IPv4/IPv6 DNS bind on that port. Against an IPv4 DNS bind, an IPv4-mapped web bind (`::ffff:a.b.c.d`) is compared as its IPv4 address (a mapped wildcard covers all IPv4); a native specific IPv6 web bind does not cover IPv4. |
| `web.bind` | string (IP address) | `"127.0.0.1"` | Bind address for the web server. The admin UI is served over plain HTTP; see the exposure warning below. Migrated v1 documents keep their previous bind unless `--adopt-safe-defaults` is used. |
| `web.metrics_auth` | boolean | `true` | Require authentication (token or session) for `/metrics`. |
| `web.trusted_proxies`| array of IP addresses | `[]` | Individual proxy IPs trusted to supply `X-Forwarded-For`/`X-Forwarded-Proto` (CIDR is **not** supported here). |
| `web.public_url` | string | `None` | Explicit external admin URL. The scheme (`http://` or `https://`) decides Secure cookies/HSTS and whether a declared TLS reverse proxy suppresses the plaintext warning. |
| `web.tls_terminated_by_proxy` | boolean | `false` | Declare that a trusted reverse proxy terminates TLS in front of the admin UI. Used only for the exposure warning when `public_url` is unset. |
| `web.idempotency_enabled` | boolean | `true` | Enable `Idempotency-Key` processing for the allowlisted mutating `/api/v2` endpoints (config apply, rewrites, client groups). `false` makes the header inert; unkeyed requests are unaffected. See ADR-0012. |
| `web.idempotency_ttl_hours` | integer | `24` | Idempotency-record lifetime in hours, range `1`–`168`. A replay after this window can execute the mutation again. |
| `web.idempotency_max_entries` | integer | `10000` | Maximum number of stored idempotency records, range `100`–`100000`. Expired rows and the oldest completed rows are evicted; `pending`/`unknown` rows are never evicted before their TTL (a stale `pending` row is promoted to `unknown`). Cleanup runs at startup and every 10 minutes, bounded to 1,000 rows per sweep. |
| `web.acme_enabled` | boolean | `false` | Deprecated v1 alias for `acme.enabled`; migrated to `[acme]`. |
| `web.acme_email` | string | `None` | Deprecated v1 alias for `acme.email`. |
| `web.acme_domains` | array of strings | `[]` | Deprecated v1 alias for `acme.domains`. |
| `web.acme_staging` | boolean | `false` | Deprecated v1 alias for `acme.staging`. |
| `web.acme_cache_dir` | string | `None` | Deprecated v1 alias for `acme.cache_dir`. |
| `auth.session_ttl_hours` | integer | `24` | Web session lifetime before re-authentication is required (must be ≥ 1). |
| `auth.login_rate_limit` | integer | `5` | Maximum failed login attempts allowed per minute per IP before lockout. |
| `auth.session_persist` | boolean | `true` | Persist sessions (`sessions.toml`) and API tokens (`tokens.toml`) in `data_dir` (0600). Sessions/tokens survive restarts until their TTL, but are revalidated against `users.toml` on load and on every request (account exists, role and credential epoch match); entries written before credential epochs existed are rejected once, so users re-login and API tokens are re-issued after upgrading. Corrupt stores are backed up and start empty. Stop the service before `sito reset-sessions`; the reset refuses to run against a live server unless `--force` is given. |
| `auth.token_default_ttl_days` | integer | `90` | Default lifetime of newly created API tokens in days; `0` means no expiry. An explicit `0` remains an operator opt-out even when a maximum is configured: omitted `expires_in_days` uses this value. |
| `auth.token_max_ttl_days` | integer | `365` | Maximum lifetime an operator may assign to a newly created API token, in days; `0` disables the maximum. Accepted range is `0` or `1`–`3_650`. When non-zero, a non-zero `auth.token_default_ttl_days` must not exceed it; longer per-token `expires_in_days` values are rejected with `400 Bad Request`, and an explicit `expires_in_days = 0` (no expiry) is rejected. Existing tokens are never shortened or expired by changing this value. |
| `auth.api_rate_limit_per_minute` | integer | `600` | Account-wide ceiling for authenticated `/api/v2` requests per minute; `0` disables it. Accepted range is `0`–`1_000_000`. A session and every API token owned by the same account share one bucket; legacy ownerless tokens are limited per token. Exceeding it returns `429` with an RFC 7807 body and `Retry-After`. Existing per-IP login/TOTP and per-endpoint stats/query-log limits still apply (the stricter limit wins). Hot-applied on `PUT /api/v2/config`; no restart needed. |

`[web]` and `[auth]` are parsed into typed structs (`WebConfig`, `AuthConfig`)
with `deny_unknown_fields`; the single validator (`Config::validate_full()`)
checks port, URL scheme, ACME alias consistency and auth TTL/lockout bounds at
startup, `check-config`, API writes, restore and HA apply.

> [!WARNING]
> `web.bind` defaults to `127.0.0.1` in config v2 and the admin UI is served
> over plain HTTP by axum (the DNS `[tls]` certificate never protects the admin
> scheme). Do not expose port `8080` to the internet. The server emits a
> startup warning when the UI is reachable beyond loopback unless an
> `https://` `web.public_url` (or `web.tls_terminated_by_proxy = true` with no
> public URL) declares a TLS reverse proxy. For remote access, use an SSH
> tunnel or a TLS reverse proxy.


The running server holds an exclusive advisory lease on `<data_dir>/sito.pid`
and keeps users, sessions, API tokens and the auth generation in memory.
`sito reset-sessions` and `sito reset-admin` inspect that lease and refuse to
run while it is held, because a file-only reset would not revoke live
credentials. Stop the service (`sudo systemctl stop sito`), run the reset, then
start it (`sudo systemctl start sito`). `--force` performs the on-disk reset
while the server runs and warns that live sessions/tokens and any new admin
password take effect only after a restart. A leftover `sito.pid` from a crash is
harmless: only the lock, not the file's existence, marks the service as running.

Accounts are stored in `<data_dir>/users.toml` (0600). TOTP secrets are
encrypted at rest with AES-256-GCM using `<data_dir>/totp.key` (0600, created
automatically). Treat `totp.key` as a credential: **back it up together with
`users.toml`**. Restoring both is equivalent to the previous plaintext user
store; restoring only one is a lockout. If the key is missing or does not match
the stored secrets, the server refuses to start rather than silently disabling
2FA (`sito reset-admin` is the recovery path). An HA slave keeps its own
`totp.key`; `users.toml` is never replicated or included in HA bundles.

While a first-boot setup token is active, or `users.toml` still contains the
bootstrap `admin` / `adminadmin` credential, the HTTP middleware disables login,
token authentication and every non-wizard API/UI route. Only `/wizard`,
`/ui/wizard/*`, static assets, `/health` and `/status` remain reachable. On an
already-configured deployment this state is recovered by stopping the service
and running `sito reset-admin` (then starting it again): without `--password` it
generates a new random password and prints it once, supplied passwords must pass
the shared policy, and non-admin accounts are preserved unless `--reset-all` is
given. The command refuses to run while the service lease is held unless
`--force` is passed.

Two additional `[web]` keys are read from the raw table:

* `web.public_url` (string, unset) — external URL of the admin UI. Its scheme
  decides `Secure` cookies, HSTS and the expected CSRF origin. Set it when the
  UI is reached through a reverse proxy; it is authoritative over request
  headers and over the DNS `[tls]` certificate settings.
* `web.tls_terminated_by_proxy` (boolean, `false`) — TLS is terminated by a
  trusted reverse proxy in front of the server (the immediate peer must be in
  `web.trusted_proxies` or `X-Forwarded-Proto` is ignored).

The admin scheme is never derived from the DNS DoT/DoH certificate config.


---

## 12. `[stats]` — Metrics and Query Logging

```toml
[stats]
# `retention_days` also accepts the legacy alias `query_log_retention_days`
retention_days = 90
rollup_retention_days = 365
rollup_client_names = false
# Conservative dirty/no-rows guard only; not a performance feature. Keep false.
watermark_skip = false

[privacy]
anonymize_querylog = false
```

| Key | Type | Default | Description |
|---|---|---|---|
| `stats.retention_days` | integer | `90` | Days to keep detailed per-query records before automated pruning and hourly aggregation (must be ≥ 1; alias: `query_log_retention_days`). |
| `stats.rollup_retention_days` | integer | `365` | Days to keep hourly rollups (aggregate totals, top domains and keyed-hash client identifiers) before deleting them (must be ≥ 1). |
| `stats.rollup_client_names` | boolean | `false` | Include client display names in hourly rollups. Off by default; raw client IPs are never stored in rollups (keyed BLAKE3 hashes are used). |
| `stats.watermark_skip` | boolean | `false` | When `true`, retention may skip a closed hour only when it has no `stats_dirty_hours` marker and no detailed rows. Discovery is still the existing `MIN(ts)` loop; empty and rollup-only hours are not enumerated, and the watermark is not read. This is a conservative correctness/cleanup guard, **not a performance feature**; keep `false`. A missing or unexpected marker table disables the guard for that sweep and runs the full path. |
| `privacy.anonymize_querylog` | boolean | `false` | Mask client IPs (/24 for IPv4, /56 for IPv6) before persisting to database and before live-tail broadcast. IPv4-mapped (`::ffff:a.b.c.d`) and IPv4-compatible (`::a.b.c.d`) IPv6 spellings use the embedded IPv4 `/24`; the `::` and `::1` special addresses keep the IPv6 `/56` mask. |

The `stats_dirty_hours` SQLite table is durable reopen state for late/backdated
rows, not a performance feature. Every database open creates it with
`CREATE TABLE IF NOT EXISTS` and no schema version bump, so 1.9.x and existing
2.0 databases open in place; an older 2.0.0-rc table with nullable
`first_seen`/`last_seen` is rebuilt in the same additive transaction (markers
preserved, no PII involved) to the ADR-0013 shape. The query-log writer records
one bounded `closed_hour_insert` marker per closed hour in the same transaction
as the detailed insert. Markers are removed when the hour is re-aggregated and
by an explicit bounded no-row cleanup that runs at startup and after every
retention/clear sweep, independently of the flag. Retention consults the table
only when `stats.watermark_skip = true`; a marker forces the hour to be
processed. The default is `false`, a marker only disables a skip, and enabling
the flag is not a speedup: the existing loop already avoids empty hours.

`[stats]` and `[privacy]` are typed sections parsed with `deny_unknown_fields`;
`retention_days` and `rollup_retention_days` must be at least 1, so a zero
cannot silently delete every row while query logging is advertised as enabled.
The one-validator pipeline rejects an unknown or removed `[stats]`/`[privacy]`
key before any retention task starts.

> Clearing the query log (`DELETE /api/v2/querylog`, `sito clear-query-log`, or
> the UI “Clear Logs” button) deletes both `query_log` and `stats_hourly` by
> default. Pass `?keep_aggregates=true` (API) or `--keep-aggregates` (CLI) to
> preserve rollups. The keep-aggregates clear folds rows into hourly rollups in
> bounded 5,000-row chunks, commits each chunk, and is safely resumable if
> interrupted. Each chunk re-reads and merges the live rollup row, so a
> concurrent retention update is preserved; in-process retention and clear are
> serialized. Large clears are vacuumed (and a resumed clear vacuums when its
> completing run empties the detailed log) and
> SQLite runs with `secure_delete=ON`. Rollup client IPs are keyed BLAKE3
> hashes using `<data_dir>/stats-salt` (0600). Query-log cursors are
> tamper-evident with HMAC-SHA256 keyed by `<data_dir>/querylog_cursor.key`
> (0600); deleting or replacing that key invalidates all outstanding cursors
> on the next start, and clients restart from the first page. Client names are omitted unless
> `rollup_client_names = true`. Switching `rollup_client_names` from `true` to
> `false` scrubs names from existing rollups immediately on a live config
> apply (the scrub runs in one `BEGIN IMMEDIATE` transaction, so it waits for
> an in-flight retention/clear writer and later writers see the `false` policy).
> Startup re-runs the same sync if the marker did not commit. Archived
> per-client rows therefore show the keyed hash (`blake3:…`) instead of a raw
> address for data older than the detailed query-log retention. Symlinked
> `stats.db`, `stats-salt` or `querylog_cursor.key` paths are refused. Hashes written by the
> unreleased pre-release base may use the legacy `b3:` prefix; both prefixes
> are recognized and are never re-hashed. Existing raw
> rollups are hashed once on startup by the database backfill; existing raw
> `query_log` rows are not retroactively anonymized. `sito clear-query-log`
> takes the service lease and refuses a running server unless `--force` is
> given. Retention accumulates exact per-hour counts in per-connection SQLite
> temp tables; those temp rows can transiently contain raw client IPs during a
> sweep and are cleared at sweep start and after each hour. Top lists are
> merged into `stats_hourly` after every chunk, so a crash after a chunk keeps
> the contributions of already-deleted rows. The final per-hour top-N sort runs
> inside the chunk transaction and can be expensive for a pathological hour
> with very many distinct domains/clients.

**Retention and clear capacity notes.** Normal retention is hour-bounded and
commits each hour separately, so a backlog is pruned without holding the
writer lock for the whole sweep; the per-connection temp tables hold at most
one hour of distinct domains, clients and upstreams and are cleared after each
hour. The `keep_aggregates=true` clear uses the same bounded shape: it processes
the oldest remaining hour in row-bounded `(ts, id)` chunks of 5,000 rows,
commits each chunk separately, and then moves to the next hour. The top-list
accumulator is cumulative for the hour (the temp tables are not cleared per
chunk), so a heavy hitter below a chunk-local top-N but in the hour's top-N is
preserved; only the counters are per-chunk deltas. Memory is therefore bounded
to roughly one hour of distinct values and the writer lock is held for at most
one chunk. On the normal path a committed chunk already contains the rollup
contribution of the rows it deleted, so an interrupted clear leaves a consistent
prefix and re-running the command resumes from the oldest remaining row without
double counting. The one exception is the deleted-rollup case below: a chunk
still clears its detailed rows but writes no rollup because the hour's rollup
row was deleted after the clear observed it. Each chunk re-reads the current
`stats_hourly` row inside the write
transaction, merges the pre-clear snapshot plus the run's cumulative counts,
and adds any positive-only external top-list delta; a concurrent rollup update
is therefore preserved, a deleted rollup row is not resurrected, and a zero-row
chunk never creates an empty rollup. Top-list exactness across a *failed* run is
bounded by the top-N stored at the interruption point: an entity below that
snapshot cannot be recovered by the retry (its remaining chunks are still
counted), while counters stay exact and an uninterrupted run matches retention.
The in-process maintenance lock
serializes retention and the clear, so a live API/UI clear cannot overwrite the
retention scheduler's top lists. The CLI path takes the service lease and
refuses a live server unless `--force`; the API/UI path necessarily runs live,
so rows written after their hour was processed can survive until the next
clear/retention—stop the service and use the CLI when a complete clear is
required. A deterministic 1M-row / 90-day fixture (60,435-row heavy hour,
mostly seven-row same-timestamp batches, 2,160 hours) is measured by gated
tests in `crates/sito-stats/src/db/capacity_tests.rs`:

```bash
cargo test -p sito-stats --all-features --lib db::capacity_tests \
    -- --ignored --nocapture --test-threads=1
```

Those tests are `#[ignore]`d and are not part of default CI. Hand-collected
samples from a shared Linux x86_64 dev host in the unoptimized `test` profile:
a 90-day steady-state retention sweep pruned 20,997-21,248 rows in 2.1-4.1 s
across 49 chunks; a full-backlog retention sweep drained all 1,000,000 rows in
35.6-52.9 s across 2,172 chunks; the `keep_aggregates` clear folded the
remaining ~978,800 rows in 35.4-169.9 s across 2,124 chunks (the 169.9 s sample
ran while another local service used >16 CPUs). These are observations, not
bounds. A 2026-11-28 re-run of all four gated tests on the integrated tree
(`84eb87a`) observed steady-state 2.0-3.1 s/49 chunks, full backlog
37.3-75.4 s/2,172 chunks, clear 36.1-74.2 s/2,124 chunks and 100k anonymize
5.9-7.7 s/100 chunks; the flag-on dense full backlog was 35.2-93.0 s with 0
skipped hours (no-regression, not a speedup), and peak RSS was 18.6-34.2 MiB.
The fixture database lived on tmpfs in two runs and on ext4 in two runs; the
ext4 chunk sweeps were 1.5-2.6x slower because every chunk fsyncs, so compare
samples only within a storage class. The implementation commits each ≤5,000-row chunk in its own
`BEGIN IMMEDIATE` transaction; the test pins the chunk counter to the per-hour
ceiling sum **and** independently observes committed `stats_hourly` progress
and `PRAGMA data_version` changes from a second connection mid-sweep, so a
single transaction around the whole loop would fail. Whole-process peak RSS
stayed at 16-34 MiB across every phase (including the polling connection)
instead of growing with the row count. The compacted 1M-row database was
213 MiB (about 0.21 GiB per 1M rows including indexes) and the 2,160 hourly
rollups were 34 MiB; a bulk load or full sweep transiently needs about 2x the
compacted size for WAL and `VACUUM` scratch, so reserve at least three times
the expected detailed-log size. These are dev-host debug-build observations,
**not a production SLA**; scale data size linearly and measure wall time on the
deployment hardware. The exact commands, captured output and
recommended sizing are in
[the migration guide](2.0-migration.md#6-database). `stats_watermark` is still
written for progress diagnostics and v1.9 schema compatibility, but no
production path reads it to skip rows: the aggregate read, rollup upsert,
watermark update and delete share one transaction per chunk. In the retention
sweep a row is not deleted unless its rollup contribution committed, and a
backdated row is re-aggregated on the next sweep. The `--keep-aggregates` clear
shares that transaction but has one documented exception: `hour_had_rollup` is
evaluated per hour when the clear reaches that hour. If the hour's
`stats_hourly` row existed then but was deleted mid-run by rollup retention, the
clear skips the upsert and clears the detailed rows without resurrecting the
rollup; a row already absent when the clear reached its hour is recreated
normally. This is an
accepted 2.0 residual, not a missing read optimization;
see [migration §10.1](2.0-migration.md#101-backendstats-residual-b7). Enabling
`privacy.anonymize_querylog` is forward-only: old
detailed rows are never rewritten automatically. Run `sito db anonymize --all`
to rewrite them (review the plan with `--dry-run` first); see the migration
guide.

> Query logging is always enabled when `[stats]` is present. Prometheus metrics
> are exposed at `/metrics` and require a Viewer-or-higher bearer token or
> session when `web.metrics_auth = true` (the default); set
> `web.metrics_auth = false` only for a deliberately unauthenticated scrape
> network.

---

## 13. `[ha]` — High-Availability Master/Slave Replication

> **Optional build feature.** `[ha]` is only usable in a build compiled with the
> `ha` feature. Official release archives and the container image include it;
> the default source build does not. A no-HA build rejects `[ha]` and
> `server.role = "slave"` at startup, `check-config`, API writes and restore
> with an error naming the `ha` feature, and its `/api/v2/ha/*` routes return
> `501 ha_not_supported`. Build HA from source with
> `cargo build -p sito --features ha`.

```toml
[ha]
replication_port = 8953
# ping_interval_secs = 15        # master heartbeat; slaves silent for 3x are dropped
# require_slaves = false         # master readiness needs >= 1 synced slave
# require_all_slaves = false     # master readiness needs every connected slave synced

# On Slave instance:
# master_url = "wss://192.168.1.10:8953"
# master_url = "wss://[2001:db8::10]:8953"   # bracketed IPv6 literal
# master_fingerprint = "blake3:4f8a12..."
# master_pubkey = "<ed25519 public key>"   # required on slaves (signed bundle verification)
# cert = "/etc/sito/ha_slave.crt"
# key = "/etc/sito/ha_slave.key"
# ca = "/etc/sito/ha_ca.crt"
```

| Key | Type | Default | Description |
|---|---|---|---|
| `replication_port` | integer | `8953` | Mutual-TLS WebSocket port for config synchronization. |
| `listen_addr` | string | `"0.0.0.0"` | Address the master replication listener binds to. |
| `master_url` | string | `None` | (Slave only) WebSocket URL of the master instance. IPv6 literals must be bracketed, for example `wss://[2001:db8::10]:8953`. |
| `master_fingerprint` | string | `None` | (Slave only) Expected Blake3 public certificate fingerprint of master for pinning. A configured pin is always enforced. |
| `master_pubkey` | string | `None` | (Slave only, **required**) Ed25519 public key of the master used to verify signed configuration pushes. Protocol v2 also binds a BLAKE3 config digest and this key's fingerprint into every signed bundle. |
| `cert` / `key` / `ca` | string | `None` | Paths to mTLS certificates and CA bundles for replication. When `ca` is set, the peer chain is validated against it **including hostname/SAN verification**, even when BLAKE3 pinning is also configured. CA-only verification is supported and does not require `allow_unpinned_tls`. |
| `ping_interval_secs` | integer | `15` | Master heartbeat interval. Slaves silent for 3× this interval are disconnected and removed from the active tracker. |
| `slave_token` | string | `None` | Pre-shared token for slave authentication. Mandatory on **both** ends when replication is plaintext `ws://` (it is the only peer authentication without TLS). |
| `pinned_slave_fingerprints` | array of strings | `[]` | BLAKE3 fingerprints of slave certificates accepted by the master. |
| `allow_unpinned_tls` | boolean | `false` | Explicit no-verification opt-out. It only applies when neither `master_fingerprint` nor `ca` is configured; a configured pin or CA is always enforced. |
| `allow_insecure_ws` | boolean | `false` | Explicit plaintext-WebSocket opt-in. A master without `cert`/`key` refuses to start the replication listener, and a slave refuses a `ws://` `master_url`, unless this is `true`. Plaintext requires a non-empty `slave_token` and is rejected together with TLS-only material (`pinned_slave_fingerprints`, `ca`, `master_fingerprint`). Never implicit, and there is no TLS→plaintext fallback. |
| `require_slaves` | boolean | `false` | (Master only) Make HA readiness not-ready until at least one connected slave is synced to the current configuration version. Ignored by the slave role. |
| `require_all_slaves` | boolean | `false` | (Master only) Make HA readiness not-ready until every connected slave is synced to the current configuration version. Zero connected slaves is also not ready. Implies `require_slaves`. |
| `stats_interval_secs` | integer | `30` | Interval between slave-to-master statistics reports. |
| `promotion` | table | — | Opt-in automatic promotion with a lease witness ([ADR-0010](adr/0010-ha-automatic-promotion.md)). The default `enabled = false` keeps every promotion field inert. |

`allow_insecure_ws` is the only way to permit plaintext replication; it is
never inferred from a missing certificate. On a master, omitting `cert`/`key`
without the flag makes the listener refuse to start and report the reason in
`GET /api/v2/ha/status` (and in the readiness reasons of `/api/v2/status`; the
generic `/health` endpoint only returns 200/503); on a slave, a `ws://`
`master_url` is rejected during configuration load and again before the runtime
opens a socket. Plaintext requires a non-empty `slave_token` on **both** ends:
without TLS it is the only peer authentication, and a tokenless node could
otherwise be promoted into an unauthenticated plaintext master. A client
`cert`/`key` configured on a plaintext slave is inert (a warning says so);
those files are only used for `wss://`. A `wss://` connection always performs
the TLS handshake and honors the configured pin, CA, SNI/server name and client
certificate; a TLS failure is reported as a failure and never falls back to
plaintext. Because pins and CAs can only be enforced inside TLS, combining
`allow_insecure_ws = true` with `pinned_slave_fingerprints`, `ca` or a
slave-side `master_fingerprint` is a validation error rather than a silently
ignored control. Plaintext is intended **only** for a trusted, private or
loopback link between colocated nodes; use `wss://` everywhere else.
`sito check-config` prints the risk (or reports that a leftover flag is inert
because TLS is configured) and startup logs the same warning. Automatic
promotion reuses this transport policy: a promoted master is validated as a
master (token, TLS/plaintext consistency, pin/CA contradiction) and must bring
its replication listener up before it becomes writable, so promotion cannot
bypass the policy.

`require_slaves` and `require_all_slaves` are opt-in: both default to `false`,
so an upgraded master keeps the previous behavior and stays ready (given a
healthy listener and last publish) even with no connected slaves. When enabled,
"synced" means the slave's acknowledged version equals the master's current
published version **and** no divergence (ahead, newer term, or payload fork) is
latched for that slave; a slave ahead or behind does not count. `require_all_slaves`
is the stronger policy and also fails with zero slaves. The unmet requirement
appears in `readiness_reason` (and therefore in `/health`) with counts, for
example `HA requires at least one synced slave (0/2 connected)` or
`HA requires all slaves synced (1/2 synced)`. The fields only gate master
readiness; the slave role ignores them and does not change its own readiness.
With `replication_port = 0` no slave can connect, so setting either requirement
keeps readiness not-ready (the listener itself remains intentionally disabled).

`GET /api/v2/ha/slaves` reports each connected replica with `synced_version`,
`lag`, `diverged`, `bundle_hash_known` and a bounded `recent_acks` history. The
history keeps the newest eight ACK records per peer, oldest first; each record
carries `version`, `term`, `applied`, optional `conflict`/`error` and `at`. It
is in-memory master state, not a durable audit log. `bundle_hash_known` is true
only when that peer advertised `have_bundle_hash` in its HA `Hello`.

#### DNS client ACL in HA

`clients.default_policy` and every `[clients.acl]` key are **shared
configuration**: they are included in the sanitized bundle and the
shared-projection digest. `clients.client_id_secrets` stays node-local and is
the only client field removed by the sanitizer. There is no `[ha]` ACL key, no
per-node ACL override and no node-local allow file.

- For the same observed source address and the same applied bundle, every
  ACL-aware node makes the same decision. Different nodes may observe different
  addresses (NAT, proxy, reverse path) and then legitimately differ; that is a
  per-observed-source guarantee, not a per-device one.
- A disconnected slave keeps serving the last applied ACL. There is no fallback
  to allow on disconnect.
- **Fresh/rebuilt slave:** a slave with no applied watermark does not bind DNS
  listeners. It starts the admin/HA client, reports `acl_unprovisioned`, and
  waits for the first valid bundle. Listeners start only after the bundle is
  applied, persisted **and** the watermark write succeeds, so a rejected bundle
  or a failed watermark write keeps DNS unbound. A restart with a watermark
  serves the persisted applied configuration immediately. A first-boot slave
  cannot serve DNS while the master is unavailable; recover the master or use
  the documented recovery procedure.
- **Invalid bundle:** any ACL validation error (bad enum, CIDR, duplicate,
  allow/deny conflict, over-cap list) rejects the whole bundle atomically. The
  slave keeps its previous ACL/runtime generation and reports `Degraded`.
- **Mixed versions:** a slave advertises the `client_acl` capability and
  `have_bundle_hash` in its HA `Hello`. While the published configuration has
  `default_policy = "deny"`, a connected slave that does not advertise
  `client_acl` makes master readiness report `acl_capability_missing` and logs
  a warning (on the Hello and on the allow→deny publish transition). While
  automatic promotion is enabled, a peer that omits `have_bundle_hash` makes
  readiness report `promotion_peer_capability_missing`; `/api/v2/ha/slaves`
  shows `bundle_hash_known: false`. Upgrade every DNS-serving node before
  enabling deny, and upgrade every peer before enabling promotion. Until then a
  mixed-version cluster must stay on `default_policy = "allow"` and leave
  promotion disabled.
- **Promotion:** automatic promotion is governed by ADR-0010. A promoted node
  keeps the shared ACL it last applied and requires that a candidate has applied
  a valid bundle (an unprovisioned or diverged slave reports not-ready and is
  ineligible). The promotion engine never invents a policy for an unprovisioned
  node. See [the promotion status and CLI](#promotion-status) and
  [the runbook](runbook-ha.md#2-manual-slave---master-promotion-procedure).
- **Multi-site:** the allow list must contain every site's client networks.
  A site-B network omitted from `[clients.acl] allow` is denied on every node
  after the bundle applies. That is a shared-policy decision, not a local
  default.
- ACL metrics are per node and are not merged into the master's registry. Scrape
  each node separately. Denied queries are intentionally absent from the query
  log and unidentified-client discovery.

#### `[ha.promotion]` — automatic promotion with a lease witness

Automatic promotion is **opt-in and default `false`**. The witness is a separate
`sito ha lease-server` process on a third host (not either HA node); the client
uses TLS with CA verification, an optional BLAKE3 pin of the DER server
certificate, and a shared bearer token from a `0600` file. There is no
plaintext or unauthenticated fallback. When `enabled = false` no witness client,
promotion thread, readiness gate or new file is created, and every other key in
this table is inert except `backend` and `state_distribution`, whose values are
always validated. All promotion keys are startup/restart-only and are not
hot-reloaded.

```toml
[ha.promotion]
enabled = false
candidate = false
cluster_id = "home-dns"
node_id = "sito-node-a"
backend = "witness"
lease_ttl_secs = 30
renew_interval_secs = 10
# heartbeat_timeout_secs = 45      # default: max(45, 3 * ha.ping_interval_secs)
require_manual_confirmation = false
reconcile_window_secs = 10

# Phase 2 (state_distribution = "encrypted_key") only:
# distribution_recipient = "age1..."            # master: candidate age recipient
# distribution_identity_file = "/etc/sito/ha_age_identity"  # candidate: 0600 identity
# revoked_distribution_recipients = []          # retired/compromised recipients

[ha.promotion.witness]
url = "https://witness.lan:8954"
ca = "/etc/sito/certs/witness-ca.crt"
# server_name = "witness.lan"       # default: the URL host
# fingerprint = "blake3:<64 hex>"   # optional DER certificate pin, in addition to CA
token_file = "/etc/sito/witness.token"  # 0600, one shared cluster token
```

| Key | Type | Default | Description |
|---|---|---|---|
| `promotion.enabled` | boolean | `false` | Master gate for automatic promotion. When false, bounds are not validated and the feature is inert. |
| `promotion.candidate` | boolean | `false` | Exactly one slave in the cluster may try to acquire the lease. Requires `server.role = "slave"` when enabled; when disabled it is inert (a `true` value on a master only logs a startup warning). |
| `promotion.candidate_node_id` | string | `None` | Stable `node_id` of the designated candidate. Required on every node when `state_distribution` is not `"manual"`; on the candidate it must equal `node_id`, and the master refuses to distribute state to any other peer. 1–64 characters from `[A-Za-z0-9._-]`; validated even when disabled. |
| `promotion.candidate_fingerprint` | string | `None` | BLAKE3 fingerprint (`blake3:<64 hex>` or bare hex) of the candidate's authenticated TLS client certificate (DER). Required on every node when `state_distribution` is not `"manual"`; the master binds the requested candidate `node_id` to the certificate fingerprint presented in the mTLS session, so a capable peer cannot impersonate the candidate by claiming its id **provided each node has a unique client certificate**. If peers share the pinned certificate, a peer holding it can still claim the candidate id for phase-1 public state/certificate distribution; phase 2 still requires the candidate's age identity. A plaintext session has no certificate and receives no automatic distribution. |
| `promotion.cluster_id` | string | `None` | Stable cluster identifier, 1–64 characters from `[A-Za-z0-9._-]`; must match the witness. Required when enabled. |
| `promotion.node_id` | string | `None` | Stable per-node identifier, 1–64 characters from `[A-Za-z0-9._-]`; unique per node. Required when enabled. |
| `promotion.backend` | string | `"witness"` | Lease backend. Only `"witness"` is supported in 2.0; any other value is rejected as `unsupported_lease_backend` even when disabled. |
| `promotion.state_distribution` | string | `"manual"` | Automatic state/certificate/key distribution over the authenticated replication channel. `"manual"` keeps the operator copy procedure. `"public_artifacts"` enables phase 1: a signed `ha_state.toml` projection plus public certificate/CA material; the private signing key and TLS private key remain operator-provisioned. `"encrypted_key"` enables phase 1 plus the phase-2 encrypted Ed25519 signing-key envelope, addressed to the candidate's age/X25519 recipient. Any other value is a validation error naming the key, even when promotion is disabled. Distribution is inert unless `ha.promotion.enabled = true` and this node is the candidate. |
| `promotion.distribution_recipient` | string | `None` | Phase-2 age/X25519 public recipient (`age1...`) of the candidate. Required on a **master** when `state_distribution = "encrypted_key"` and `candidate_node_id` names a different node; the master encrypts `ha_signing.key` to exactly this recipient. Provisioned by the operator, never generated silently. It must not be listed as revoked. A promoted candidate validating transiently as a master does not need it when its own `node_id` is the candidate. |
| `promotion.distribution_identity_file` | string (path) | `None` | Absolute path to the candidate's age/X25519 identity file (`AGE-SECRET-KEY-1...`, mode `0600`). Required on the **candidate** when `state_distribution = "encrypted_key"`. The candidate decrypts the envelope in memory; a missing, wrong, unreadable or revoked identity fails closed and the node stays read-only. |
| `promotion.revoked_distribution_recipients` | array of strings | `[]` | Revoked phase-2 age recipients (`age1...`). The master refuses to build an envelope to any of them, and the candidate fails closed (`state_distribution_key_revoked`) if its own recipient is listed. Use for key compromise/retirement; rotate the candidate key pair before re-enabling distribution. |
| `promotion.lease_ttl_secs` | integer | `30` | Witness-side lease lifetime, 5–300 seconds and at least `3 * renew_interval_secs`. |
| `promotion.renew_interval_secs` | integer | `10` | Lease renewal period, 1–`lease_ttl_secs / 3` seconds. |
| `promotion.heartbeat_timeout_secs` | integer | — | Candidate wait before inspecting or acquiring the lease. Omitted derives `max(45, 3 * ha.ping_interval_secs)`; an explicit value must be at least `3 * ha.ping_interval_secs` and at least 1. There is no upper bound. |
| `promotion.require_manual_confirmation` | boolean | `false` | Require a local operator confirmation before acquisition. It never bypasses the lease. |
| `promotion.reconcile_window_secs` | integer | `10` | Window after quiesce for slaves to report their applied term/version, 1–60 seconds. |
| `promotion.witness` | table | — | Witness TLS and bearer-auth settings. |
| `promotion.witness.url` | string | `None` | Witness base URL: `https://host[:port]`, no userinfo, path, query or fragment. The default port is `8954`. Required when enabled. |
| `promotion.witness.ca` | string | `None` | Absolute path to the CA bundle that verifies the witness certificate. Required when enabled. |
| `promotion.witness.server_name` | string | `None` | TLS server name; defaults to the URL host and must match the certificate SAN. |
| `promotion.witness.fingerprint` | string | `None` | Optional BLAKE3 pin of the DER witness server certificate, matched in addition to the CA. `blake3:<64 hex>` and bare 64 hex are equivalent. |
| `promotion.witness.token_file` | string | `None` | Absolute path to the shared bearer token file, mode `0600`. Required when enabled. |

`check-config` validates structure, types, ranges and required keys without
contacting the witness. A valid config with an unreachable witness does not
exit; the node stays read-only with a specific reason and retries. See
[ADR-0010](adr/0010-ha-automatic-promotion.md) for the witness API, lease
semantics and failure model. The client engine, status/metrics/audit and CLI are
documented in [`ha-promotion-client.md`](ha-promotion-client.md).

##### Promotion status

`GET /api/v2/ha/status` always includes a `promotion` object. When promotion is
disabled it has the stable shape below; no witness connection, thread, file or
readiness gate exists.

```json
{
  "promotion": {
    "enabled": false,
    "candidate": false,
    "backend": "witness",
    "cluster_id": null,
    "node_id": null,
    "state": "disabled",
    "reason": "promotion_disabled",
    "term": 0,
    "version": 0,
    "bundle_hash": "none",
    "publication_state": "published",
    "published_version": 0,
    "lease_revision": null,
    "lease_expires_in_secs": null,
    "witness_reachable": false,
    "quiesce_remaining_secs": 0,
    "reconcile_remaining_secs": 0,
    "last_attempt_unix_ms": null,
    "promoted_at_unix_ms": null,
    "fenced": false
  }
}
```

With promotion enabled, `state` is one of `disabled`,
`waiting_for_master_loss`, `manual_confirmation_required`, `acquiring`,
`quiescing`, `reconciling`, `publishing`, `master`, `fenced`, `aborted` or
`unavailable`. `reason` is a stable code: `promotion_disabled`,
`not_candidate`, `master_alive`, `lease_held_by_other`, `witness_unavailable`,
`witness_auth_failed`, `witness_tls_failed`, `witness_cluster_mismatch`,
`witness_protocol_mismatch`, `lease_record_missing`, `candidate_behind`,
`candidate_forked`, `candidate_hash_unknown`, `cluster_forked`,
`candidate_diverged`, `candidate_term_ahead`, `candidate_identity_mismatch`,
`master_state_behind`, `master_state_forked`, `master_term_ahead`,
`manual_confirmation_required`, `lease_lost`, `lease_version_regression`,
`clock_step`, `state_write_failed`, `role_switch_failed`, `fenced`,
`fenced_until_reconciled`, `v1_state`, `promotion_interrupted`,
`promotion_config_invalid`, `witness_config_invalid` or
`endpoint_is_ip_literal`.

`version`/`bundle_hash` are the active bundle (which may be pending during a
promotion); `publication_state` and `published_version` identify the last
bundle actually published. `lease_expires_in_secs` is display-only: it is
computed from the node's local wall clock against the last witness-reported
expiry and is never a safety input. The top-level `ready`/`readiness_reason` remain
authoritative: a witness failure or a fence is not-ready, while merely being a
candidate or waiting is not. `witness_reachable` is a last-probe observation,
never a safety input. The object contains no tokens, private keys, certificate
material or full witness URLs.

##### Promotion metrics and audit events

With promotion enabled, `/metrics` exposes bounded-label families:

- `sito_ha_promotion_enabled`, `sito_ha_promotion_lease_held`,
  `sito_ha_promotion_term`;
- `sito_ha_promotion_attempts_total{result}`;
- `sito_ha_promotion_witness_requests_total{op,result}`;
- `sito_ha_promotion_lease_renew_failures_total`;
- `sito_ha_promotion_fenced_total{reason}`,
  `sito_ha_promotion_refusals_total{reason}`,
  `sito_ha_promotion_publish_aborts_total{reason}`;
- `sito_ha_promotion_quiesce_remaining_seconds`,
  `sito_ha_promotion_reconcile_remaining_seconds`;
- `sito_ha_promotion_last_success_timestamp_seconds` (observability only).

Labels are normalized to a fixed set (`result`, `op` and the reason codes above;
unknown values become `other`). Node IDs, holders, tokens and cluster IDs are
never labels. A configured-but-disabled cluster exposes only
`sito_ha_promotion_enabled 0`; a non-HA build exposes no promotion series.

Structured `tracing` audit records use the `sito::ha::promotion` target with
fixed fields (`node_id`, `outcome`, `reason`, `term`, `version`, `holder`) and
the events `ha.promotion.lease_acquired`, `_lease_renewed`, `_lease_lost`,
`_fenced`, `_refused`, `_quiesced`, `_reconciled`, `_completed`,
`_publish_aborted`, `_manual_confirmation_required` and
`_manual_confirmation_confirmed`. They never contain tokens, keys or
certificate material.

##### Local promotion CLI

```bash
# On the candidate, after an operator has verified master loss:
sudo -u sito sito ha confirm-promotion --confirm --config /etc/sito/config.toml

# After verifying the current master/term, remove both fence markers:
sudo -u sito sito ha clear-fence --confirm --config /etc/sito/config.toml
```

`confirm-promotion` is accepted only on the designated `candidate = true` node
with `require_manual_confirmation = true`; otherwise the file would be inert, so
the CLI refuses. It writes `<data_dir>/ha_promote.confirm` atomically (mode
`0600`) for the configured `cluster_id`/`node_id`. The running candidate consumes
it once, only after master loss, and only while it is no older than the effective
heartbeat timeout; a restart discards an unconsumed file. It never bypasses the
witness. `clear-fence` removes `ha_fence.json` and `ha_fence.pending`; it does
not grant a lease, so the node still has to acquire a new term. On a running
node, restart the service after `clear-fence`: the in-memory fenced state is not
cleared by deleting the files.

The witness is a single point of **availability**, not safety: if it is
unreachable, the current master fences after the TTL and no promotion happens
until it returns. DNS reads continue from the last snapshot. Run the witness on
a third failure domain and monitor it; co-locating it on an HA node is a lab-only
deployment.

HA protocol **v2** is required on every node. A `Hello` without
`protocol_version`, a v1 `ConfigPush`, or a v1 `ha_state.toml`/
`ha_watermark.toml` is refused with an actionable `protocol_mismatch` (close
reason, log, readiness reason and the `sito_ha_protocol_rejections_total`
counter). Rejecting a bad peer never changes the listener or master readiness.
Upgrade the master first and then each slave; downgrade requires restoring the
pre-upgrade state/watermark and certificate backups. See the
[HA runbook §7](runbook-ha.md#7-ha-protocol-v2-upgrade-and-downgrade).

Runtime limits are fixed: 1 MiB maximum WebSocket message/frame, 4 MiB of
queued bundles per slave (older pushes coalesce to the latest active bundle),
10 s send and handshake deadlines, and 64 global/8 per-source-IP concurrent
sessions (the per-IP permit covers the whole session, not only the handshake).
A publish response with `ha_publish.status = "queued"` means at least one slave
was enqueued (directly or coalesced), not delivered; inspect
`slaves_connected`/`slaves_queued`/`slaves_coalesced` and the slave ACKs in
`GET /api/v2/ha/slaves`. If slaves are connected but every channel is closed,
nothing was queued and the status is `connected_no_delivery`. An oversized
bundle returns `TooLarge`, is not persisted/broadcast, and is not retried:
reduce the shared configuration. Private keys (`cert`/`key`, `ca.key`, and the
Ed25519 signing key) are `0600`; reusing an existing CA repairs `ca.key` to
`0600` without rewriting it.

The slave stores a **single** `master_fingerprint`; the master stores a list of
accepted `pinned_slave_fingerprints`. During certificate rotation, the master
can pin both the old and new slave fingerprints at once, while each slave must
switch its one master fingerprint to the new value. `allow_unpinned_tls = true`
is an explicit insecure opt-out only when no pin and no CA are configured; with
`ca` configured, the chain and server-name/SAN are still checked. CA-only
verification is a supported trust mode.

Private keys referenced by `key` are read by the unprivileged service account
(`sito` under systemd, uid/gid `65532` in the container image). Generate them
with ownership transfer (`sito ha gen-certs --uid <UID> --gid <GID>`, both
required together) or `chown` them after copying; a key owned by another user
fails the mTLS listener even though DNS keeps answering. Replication readiness
is exposed as `ready` and `readiness_reason` in `GET /api/v2/ha/status`; the
unauthenticated `/health` endpoint reports only a generic ready flag, and the
`healthcheck` subcommand fails when `[ha]` requires replication but the master
listener or slave handshake is not ready. Because
readiness is reported by the admin web listener, keep `[web] enabled = true`
(the default) on HA nodes; with the web listener disabled the healthcheck
fails closed rather than assuming replication is healthy.

#### Offline Ed25519 signing-key rotation

The master's `data_dir/ha_signing.key` (mode `0600`) is recorded in
`ha_state.toml` as `signing_key_pubkey`; slaves trust exactly one key in
`[ha] master_pubkey`. Losing or replacing the key outside this command makes
startup fail closed rather than silently re-sign the persisted bundle. There is
no dual-key protocol and no hot rotation; every slave must be updated and
reconnected after the master rotates.

```bash
# Stop the service first; the command refuses while the lease is held.
sudo -u sito sito ha rotate-signing-key \
  --config /etc/sito/config.toml \
  --confirm \
  [--term N] [--version V]
```

The command is offline: it backs up the old key and `ha_state.toml` (mode
`0600`), generates a new `0600` key at the same path, re-seals `ha_state.toml`
with the new `signing_key_pubkey` and a strictly higher term/version, and prints
the new `master_pubkey` plus the restart/verification steps. A requested
`--term`/`--version` must be strictly greater than the current state; the
default term is `current + 1` and the default version is
`max(active bundle version, published baseline version) + 1`. Choose explicit
values above every slave's applied term/version when the master's state is
behind a replica. The command refuses an unreconciled pending/publishing
bundle, a missing/corrupt key or state, and a key/state identity mismatch.
Ownership of the old key/state is preserved across a root-run rotation.

It does not contact the witness, acquire a witness lease or publish a bundle.
On a promotion-enabled cluster the witness record term must be at least the
rotated state term (`max(applied_term, state_term)`), and `lease-admin set`
must use the preserved `published_version`/`published_hash`, never the rotated
pending version/hash. In the usual steady state the witness already records
that published version, so pass `--allow-equal-version` (alias `--term-only`)
to raise only the term; the strict default still refuses an equal version.
Update `[ha] master_pubkey` on **every** slave (and
update or remove it in the master's own config if present) and restart the
master, then each slave. Full procedure and recovery:
[HA runbook §8](runbook-ha.md#8-ed25519-signing-key-rotation-offline).

Only the CLI enforces `--confirm` and the service lease. A direct caller of
`sito_ha::rotate_master_signing_key` must stop the master and exclude every
server from the data directory for the whole call; the library validates the
key/state identity but does not inspect the service lease.

The master's `ha_state.toml` is JSON behind the historical name and uses the
v2 wrapper (`protocol_version` plus a nested `bundle`). A corrupt, v1, partial
or identity-mismatched file fails the state load closed instead of resetting
the configuration sequence to 0; with promotion enabled, a file recorded for
another cluster/node is also refused as a data-dir mix-up. The file is left
byte-for-byte in place, the error names the path, and the process exits
non-zero; every subsequent start keeps failing closed on the same file, so a
service-manager restart loop cannot bypass the failure. With promotion enabled
the engine refuses the corrupt file in place and stays read-only. Restore a
matching backup, or explicitly move the file aside and re-seed the state;
deleting the file is not a recovery step and loses the replay guard.
See [HA runbook §2](runbook-ha.md#2-manual-slave---master-promotion-procedure).

Slaves persist the last successfully applied bundle identity to
`<data_dir>/ha_watermark.toml` (JSON, mode `0600`, written atomically, wrapped
v2 shape with a required `protocol_version`) after the configuration is applied
and before the push is acknowledged. The file records the term, version, signed
payload hash, application timestamp, signing-key fingerprint and a BLAKE3 digest
of the **shared projection** of the applied `config.toml` (not the exact
per-node document). It is restored at startup: pushes from an older term are
rejected, pushes below the recorded version within the same term are rejected,
and a push at the same version is only accepted when the signed payload hash and
shared-projection digest match. A v1 or corrupt/unreadable watermark fails
startup rather than being guessed at or reset to version 0; back it up and move
it aside only as part of the coordinated v2 upgrade. The watermark is node-local
and must not be copied between slaves.

A slave must receive a frame (push, ping/pong, stats or close) within
`3 × ping_interval_secs` (default 45 s); otherwise it leaves `Synced`, records a
`readiness_reason`, and `/health` reports not ready while DNS keeps serving the
last applied configuration. The watermark also records a BLAKE3 digest of the
**shared projection** of the applied `config.toml` and the master signing-key
fingerprint; a local edit to a shared field marks the node `Degraded` and forces
a full apply before it can report `Synced` again, while node-local edits do not.
The same projection backs the edit-time read-only gate: the `PUT /api/v2/config`
handler and the shared config-apply path used by the UI handlers compare the
candidate with the running document and reject a shared-field change with
`409 Conflict`,
`type = "urn:sito:ha:shared_config_read_only"`, and a `shared_config_fields`
array of the changed dotted paths. A hot-applied node-local-only edit is
applied and persisted locally; a slave never publishes to the master and the
watermark is not extended by a local edit. Restart-only fields keep their D11
`409 restart_required` response (`server.role`, `server.instance_name`,
`server.data_dir`, `server.log_format`, `[auth]`, `[web]` enabled/bind/port,
`[tls]`, `[acme]`, `[ha]`, `[integrations]`); node-local restart-only fields
require editing `config.toml` and restarting, while shared restart-only fields
(`[auth]`, non-MikroTik `[integrations]`) must come from the master.
`server.log_level` and `server.log_format` are node-local (logging is per node)
and preserved by every push, while `[auth]` policy remains shared.
Protocol v2 refuses v1 `ha_state.toml`/`ha_watermark.toml`; before the first v2
start, back them up and move them aside on the master and every slave (see the
[HA runbook §7.2](runbook-ha.md#72-upgrade-v1-cluster--v2)). This intentionally
resets the master sequence and each slave's local replay guard and requires a
full resync; keep the v1 files for downgrade. Master publish failures are
reported through `ha_publish` on config writes and make HA readiness false.
`POST /api/v2/ha/resync` returns `200` when the request was accepted (including
a master with no connected slaves and no active bundle, which reports
`slaves_notified: 0`). It returns `503` when replication is inactive, the slave
worker is stopped, or a master has connected slaves and an active bundle but the
push could not be queued for any of them.

Replication preserves node-local identity. The master does not overwrite a
slave's `dns.bind`, `[dns.tls]`/`[tls]` certificate paths, `[acme]` account and
cache settings, the `[web]` admin identity (`enabled`, `bind`, `port`,
`trusted_proxies`, `metrics_auth`, `public_url`, `tls_terminated_by_proxy`),
`[ha]`, `server.role`, `server.instance_name`, `server.data_dir`,
`server.log_level`, `server.log_format`, `[integrations.mikrotik]` or
`clients.client_id_secrets`. Web identity is
node-local: a slave may disable the admin listener or reach it through a
different bind/proxy/URL than the master, and those differences do not make a
push fail. `dns.port` and the other listener ports are shared configuration;
the runbook's master `bind = ["0.0.0.0", "::"]` and slave
`bind = ["0.0.0.0"]` therefore coexist, including on hosts without IPv6.

If a push changes a **shared** restart-only field that is not preserved as
node-local (for example `[auth]` policy or a non-MikroTik `[integrations]`
section), the slave rejects the push before applying or persisting anything: it
keeps its previous live configuration and file, enters `Degraded`, and ACKs
`applied: false` with a `restart_required` reason naming the fields. Restart the
slave with the intended configuration (or change those fields locally) before
expecting the master to report it synced. Node-local restart-only fields
(`server.role`, `server.instance_name`, `server.data_dir`, `server.log_format`,
`[ha]`, `[web]` enabled/bind/port, `[tls]`, `[acme]`, `[integrations.mikrotik]`)
are preserved from this node and never cause a push rejection.

`[auth]` is compared as effective policy: an explicit table containing the
default values is equivalent to omitting `[auth]`, and legacy keys already
stripped from replicated bundles (`admin_password_hash`, `tokens`) do not count
as changes. Non-default `session_ttl_hours`, `login_rate_limit`,
`session_persist`, `token_default_ttl_days` or `token_max_ttl_days` still
require a restart; `api_rate_limit_per_minute` is the exception and is
hot-applied.

Cluster terms are node-persisted, not configuration keys: the master stores the
current term inside `ha_state.toml` and only an explicit promotion raises it —
automatic promotion acquires `term + 1` through the witness, while a manual
promotion edits the nested `bundle.term`/`bundle.version` and restarts (see
[`docs/runbook-ha.md`](runbook-ha.md#2-manual-slave---master-promotion-procedure)). A promotion must
raise both the term and the version above the cluster high-water mark: a higher
term alone does not bypass version continuity, so a promoted node with a stale
state file cannot roll the cluster back. Upgrade every slave before promoting a
master so the new term is persisted; a stale master from an older term then
cannot overwrite newer configuration even if its version counter is higher.

---

## 14. `[integrations.mikrotik]` — RouterOS Integration (optional, experimental)

> **Not in the default build.** RouterOS DHCP lease synchronization lives in
> the optional `sito-routeros` crate. Build it with
> `cargo build -p sito --features routeros` (or
> `cargo install --path crates/sito --features routeros`). A build without the
> feature rejects `enabled = true` at startup, in `check-config`, and on API
> writes with an error naming the missing feature; it never silently ignores
> the setting.

```toml
[integrations.mikrotik]
enabled = false
url = "https://192.168.1.1"
token_env = "MIKROTIK_API_TOKEN"
interval_s = 300
```

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | boolean | `false` | Enable automated client discovery from RouterOS DHCP server. |
| `url` | string | `"https://192.168.1.1"` | Base URL of the RouterOS REST API (`https://router.lan`). Only `https://` with certificate verification grants client identity; a plaintext `http://` URL is a lab opt-out whose leases are unverified, so identity matching ignores them. Non-HTTP(S) schemes are rejected when `enabled = true`; a query string, fragment or embedded userinfo is rejected at sync time. |
| `token_env` | string | `None` | Environment variable containing the RouterOS API token. When unset, no bearer-token authentication is attempted (use `username`/`password_env` instead). If set but unresolved or empty, sync fails instead of silently falling back to basic authentication. |
| `username` | string | `None` | Username for HTTP basic authentication when no token is used. |
| `password` | string | `None` | Password for HTTP basic authentication (prefer `password_env` to keep secrets out of the config). |
| `password_env` | string | `None` | Environment variable containing the RouterOS password. An unset or empty variable is an error, never an empty password. |
| `allow_invalid_certs` | boolean | `false` | Accept untrusted/self-signed RouterOS TLS certificates (insecure; lab use only). Leases fetched this way are marked unverified: identity matching ignores them, they are not exposed by the 2.0 admin UI/API, and they never grant a client entry's group, trusted flag or MAC identity. |
| `interval_s` | integer | `300` | Polling interval in seconds to refresh the active DHCP lease table. The runtime enforces a 5-second floor: values below `5` are raised to `5`. |

Lease use is deliberately narrow and fail-closed:

- Only **enabled** leases with `status = "bound"` are stored. Disabled leases
  and leases in any other state (`waiting`, `offered`, `expired`, `conflict`,
  or a missing status) are dropped, so they cannot grant policy.
- MAC and source-IP lease matches always apply to verified leases.
  `[clients] trust_routeros_lease_names` (default `false`) gates hostname and
  comment matching, because DHCP names are client-controlled.
- A successful response **replaces** the stored lease snapshot, including an
  empty `[]` response: after the router reports no leases, previous verified
  lease identity is gone until the next non-empty successful sync. A failed
  request (network error, non-2xx status, oversized body) leaves the previous
  snapshot in place.
- Only `https://` with certificate verification yields identity-capable
  leases. An unverified lease (plaintext `http://` or
  `allow_invalid_certs = true`) is ignored by identity matching and is not
  exposed by the 2.0 admin UI/API.
- **No status surface in 2.0.** There is no RouterOS status endpoint, admin
  page or sync metric. Observability is the server log: a successful tick logs
  `Synced RouterOS DHCP leases`, and a failed tick logs a warning that the
  previous leases are retained. A status/metrics surface is future work.
- **HA is node-local.** `[integrations.mikrotik]` is preserved as node-local
  configuration, not replicated: the master does not overwrite a slave's
  section, so each node that should sync leases needs its own router URL and
  credentials.
- The HTTP client keeps the D15 security bar: environment proxies are
  disabled, redirects are not followed, requests time out after 10 seconds,
  success bodies are capped at 1 MiB and error bodies at 4 KiB, and a
  configured but unresolved token or password is an error rather than a
  silent credential fallback.

---

## 15. `[integrations.lists]` — Curated List Updates

Point the bundled parental/service categories at operator-managed sources; a
background task downloads them through the shared subscription downloader
(ETag/If-Modified-Since, disk cache under `data_dir`, size caps) and swaps the
runtime registries without a restart. The bundled data remains the fallback
until the first successful refresh.

> [!IMPORTANT]
> The bundled parental/service lists are a **minimal built-in fallback**, not a
> maintained external dataset. They cover common providers, are not
> continuously curated, and are not a substitute for a licensed blocklist.
> Shipping a maintained external dataset is not part of 2.0; the bundled
> entries and their manifest exist to make the fallback honest and
> reproducible, not to claim upstream curation.

Refreshing a category here changes the data behind the existing group policy;
it does not enable parental control. A group still needs `parental = true` and
the matching `parental_categories`, and no source is enabled by default. See
[parental controls](parental-controls.md#broader-coverage-integrationslists)
for the mapping, fallback and audit workflow.

```toml
[integrations.lists]
refresh_hours = 24

[integrations.lists.categories.adult]
url = "https://lists.example.com/adult.txt"
license = "CC0-1.0"
# refresh_hours = 12

[integrations.lists.categories.services]
url = "https://lists.example.com/services.json"
```

| Key | Type | Default | Description |
|---|---|---|---|
| `refresh_hours` | integer | `24` | Default refresh interval in hours for categories without an override (must be ≥ 1 and at most 8760, one year). |
| `categories` | table (map of category → source) | `{}` | Sources keyed by a bundled category id (`adult`, `gambling` or `services`, case-insensitive). Unknown ids and case-insensitive duplicates are rejected at startup and on configuration writes; empty/whitespace keys are invalid. Each entry has a required `url` (`https://`, `http://` or `file://`), an optional `refresh_hours` override and an optional `license` string for operator reference. Refreshed domain lists replace the bundled content of that category; `services` expects service JSON. Operators can force an immediate refresh (bypassing the >50% shrink guard) with `POST /api/v2/integrations/lists/{category}/refresh`; `GET /api/v2/integrations/lists` reports last refresh/attempt and the most recent error. |

### `[integrations.lists.categories.<name>]` entries

| Key | Type | Default | Description |
|---|---|---|---|
| `categories.url` | string | required | Source URL for the category (`https://`, `http://` or `file://`). |
| `categories.refresh_hours` | integer | `None` | Per-category refresh interval in hours. When unset, `integrations.lists.refresh_hours` is used; must be greater than 0 and at most 8760 (one year) when set. |
| `categories.license` | string | `None` | SPDX license identifier of the upstream data, for operator reference. |

---

## 16. Hot Reload Matrix

The running server watches the file passed to `--config`. Without an explicit
flag an existing `./config.toml` is preferred, then `/etc/sito/config.toml`
(the systemd unit and container image pass `/etc/sito/config.toml` explicitly)
and re-applies the settings below in-process. A
configuration that cannot be parsed or validated is rejected as a whole: the
previous settings stay active and the error is logged. `PUT /api/v2/config`
returns **409 Conflict** with `restart_required` and persists nothing when a
restart-only field changes; `GET /api/v2/config/restart-required` previews the
matrix. `POST /api/v2/config/reload` re-reads an operator-edited file. If the
document changes a restart-only field, the reload is fail-closed: it applies
nothing live (hot fields in the same document are not applied either), returns
`200` with `restart_required`, and the file takes effect only after the process
restarts. A hot-only document applies and publishes normally.

> [!NOTE]
> The watcher compares the parsed file with the running configuration before
> applying it. An identical external save (including a file already written by
> the HA applier) is ignored and does **not** force a full re-apply. When an
> explicit reload is required, use `POST /api/v2/config/reload`: it re-reads
> the file and applies it even when the content matches the current runtime.
>
> On an HA master, an external edit that produces a bundle above the
> replication limit is rolled back in memory but the oversized file stays on
> disk. Because publication re-reads the file, `/health` remains not ready and
> republish/retry cannot succeed until the file is corrected or replaced.

### 16.1 Applied live (no restart)

| Setting | How it is applied |
|---|---|
| `server.log_level` | Log-level filter reloaded. |
| `server.update_require_signature` | Read when an update is started, not at boot. |
| `web.metrics_auth`, `web.trusted_proxies`, `web.public_url`, `web.tls_terminated_by_proxy` | Read from the live configuration when a request is handled. |
| `dns.bind`, `dns.port`, `dns.dot_port`, `dns.doh_port`, `dns.doq_port`, `dns.doh3_port`, `dns.doh_dedicated_hostname`, `dns.dot_padding`, `dns.edns_udp_size`, `dns.max_tcp_connections`, `dns.allow_plaintext_doh` | DNS listeners are stopped and rebound in-process when the listener plan changes; a failed rebind restores the previous bindings. TLS listeners need the acceptors created at startup. |
| `dns.rate_limit_per_ip` | Live rate limiters updated. |
| `dns.cache.enabled`, `dns.cache.size_mb`, `dns.cache.min_ttl`, `dns.cache.max_ttl`, `dns.cache.negative_ttl_max`, `dns.cache.prefetch`, `dns.cache.serve_stale_hours` | A change limited to TTL fields and/or `size_mb` is a warm apply: the new policy is published atomically, warm entries stay servable and are re-clamped lazily on their next access, and new inserts use the new TTLs immediately. A `size_mb` change also resizes the cache. Changes to `enabled`/`prefetch` or any filter/DNSSEC policy still advance the cache-policy epoch, making old entries unservable immediately. Direct `DnsCache` users keep the eager re-clamping `update_config` path. See [§4](#4-dnscache--caching-layer) and [migration §10.2](2.0-migration.md#102-ttl-only-cache-applies-keep-warm-entries-b8). |
| `dns.dnssec.mode`, `dns.dnssec.validate`, `dns.dnssec.ntp`, `dns.dnssec.nta`, `dns.dnssec.trust_anchors` | DNSSEC validator swapped for the new configuration; the response cache is flushed because cached validation decisions belong to the old policy. |
| `upstream.servers`, `upstream.bootstrap`, `upstream.strategy`, `upstream.timeout_ms`, `upstream.probe_domain`, `upstream.pool_size`, `upstream.weights`, `upstream.ecs`, `upstream.allow_private_targets`, `upstream.per_domain` | Global upstream manager (including `weights` and `per_domain.weights`) and per-client scoped upstream managers rebuilt, including a fresh bootstrap resolver and SSRF policy. Health state is carried over for unchanged server names; a scoped manager rebuilt because only that client's resolved weight list changed carries that client's own health, even when another client shares the same server list. Scoped managers are built from each client's own `upstreams` list and resolve weights as explicit `clients.entries[].upstream_weights` > matching global server name > default `1`. |
| `filtering.enabled`, `filtering.refresh_interval_hours`, `filtering.blocking_mode`, `filtering.blocking_ttl`, `filtering.cname_cloaking`, `filtering.fail_closed`, `filtering.anti_doh_bypass`, `filtering.max_rules`, `filtering.max_list_bytes`, `filtering.allow_empty_list`, `filtering.regex_compile_budget_ms`, `filtering.lists`, `filtering.custom_rules` | Filter engine reloaded with the new lists/rules; cached answers are flushed. List downloads continue asynchronously after the reload. |
| `clients.entries`, `clients.groups`, `clients.client_id_secrets`, `clients.trust_routeros_lease_names`, `clients.trust_arp`, `clients.timezone` | Client registry, per-group rule sets, schedule timezone and per-client upstream scopes rebuilt. |
| `rewrites.auto_ptr`, `rewrites.ttl`, `rewrites.entries` | Rewrite table replaced. |
| `privacy.anonymize_querylog` | Query-log writer updated. |
| `auth.api_rate_limit_per_minute` | Read live by the authenticated-request extractor; the limiter's atomic is updated on apply. |
| `stats.retention_days`, `stats.rollup_retention_days` | Re-read at each retention sweep: a bounded catch-up on startup (within 5 minutes) and every 24 h thereafter. |
| `stats.rollup_client_names` | Applied immediately on a live config apply: existing rollups are scrubbed when switched off, and in-flight retention/merge writes consult the live policy so a captured `true` cannot re-insert names. Forward-only for raw `query_log` rows. |

### 16.2 Requires a restart

| Setting | Why |
|---|---|
| `server.role`, `server.instance_name`, `server.data_dir`, `server.log_format` | Read once at process start. |
| `web.enabled`, `web.bind`, `web.port` | The admin HTTP listener is bound at startup. |
| `auth.session_ttl_hours`, `auth.login_rate_limit`, `auth.session_persist`, `auth.token_default_ttl_days`, `auth.token_max_ttl_days` | Auth manager is created at startup. |
| `tls.cert`, `tls.key`, `tls.sni_certs`, `dns.tls.cert`, `dns.tls.key`, `dns.tls.sni_certs`, `acme.*` | TLS/ACME setup is initialized at startup. (Certificate file *contents* are re-read by the certificate watcher; changing the configured paths needs a restart.) |
| `ha.*` | HA replication tasks are created at startup. |
| `integrations.mikrotik.*`, `integrations.lists.*` | Integration sync/refresh tasks are spawned at startup. |

> [!NOTE]
> `restart_required` is computed from the same change matrix as the table
> above: `[server]` except `log_level`, `[auth]` except
> `api_rate_limit_per_minute`, the web listener fields
> (`enabled`/`bind`/`port`), `[tls]`, `[acme]`, `[ha]` and `[integrations]`.
> Everything else applies live. Editing a config file also logs a warning for
> restart-only changes (the watcher applies the rest).
>
> On HA slaves the master's `[web]` values are replaced with the node-local
> ones before this check, so an intentional difference in web identity does
> not produce `restart_required: web`. Changing a slave's own listener shape
> still requires restarting that slave.
>
> The HA readiness healthcheck still requires the admin web listener. A slave
> with `web.enabled = false` can replicate and become `Synced`, but it reports
> not ready; this policy is unchanged.
>
> Same-transport port collisions are rejected at validation: `dns.dot_port`
> with `dns.doh_port` (both TCP) and `dns.doq_port` with `dns.doh3_port` (both
> UDP) must differ, as must any of them with `dns.port`. `dot_port` and
> `doq_port` may share a number (different protocols).
>
> `config_version` is evaluated whenever the file is loaded; only version `2`
> is accepted, and unknown keys/tables are rejected before any component is
> touched. See [`docs/config-v2.md`](config-v2.md).

---

## 17. Health and status endpoints

The config-to-runtime contract includes two readiness endpoints. They are not
configuration keys, but the hot-reload and restart rules above determine what
they report after a change.

| Endpoint | Auth | Contract |
|---|---|---|
| `GET /health` | None | `200 {"status":"ok"}` when every blocking component is ready; `503 {"status":"unavailable"}` otherwise. It exposes no component names, reason codes, setup state, paths or configuration values. During first-boot setup-pending it is unavailable until setup completes; `sito healthcheck --setup-fallback` accepts that window. |
| `GET /api/v2/status` | Viewer or higher | Keeps `version`, `uptime_seconds`, `role`, `listeners`, `acme`; adds `ready` and `reasons[]` (`component`, stable `code`, `message`, optional `since_unix_ms`). The stats probe is bounded to 750 ms and is advisory. |
| `GET /api/v2/ha/status` | Admin | Detailed HA `ready`, `readiness_reason`, `diverged`/`diverged_reason`, role/version and master public key. |
| `GET /api/v2/config/restart-required` | Admin | Read-only preview of the restart-only field matrix used by the 409 response. |

A restart-only change returns **409 Conflict** with `restart_required` and is
not persisted; hot fields report their new state after the next config apply.
The full component readiness matrix, D12 certificate ladder and HA publish
semantics are in [`docs/runbook-ha.md`](runbook-ha.md#health-and-status-endpoint-semantics-wp-17).
The operator upgrade path is in [`docs/2.0-migration.md`](2.0-migration.md).
