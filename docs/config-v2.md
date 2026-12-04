# Config v2

Config v2 is the configuration schema for the 2.0 line. It is **frozen at
WP-1.3**: later work may add optional fields with defaults (or a v2.1
migration), but must not change the meaning of an existing key or its default
without a migration.

[`docs/2.0-migration.md`](2.0-migration.md) links here from the full 2.0
upgrade guide. This page is the schema, validation, migration and restart
reference.

## 1. Version and schema freeze

- New installs (`Config::default()`) start at `config_version = 2`.
- A configuration **file** must say `config_version = 2` explicitly. The key
  was optional in 1.9, so an unversioned file is treated as a v1 document.
- Only version `2` is accepted by startup, `check-config`, API writes, backup
  restore and HA apply.
- A `config_version = 1` (or unversioned) document is rejected with:

  ```
  unsupported config_version 1: this build requires config_version = 2.
  Migrate the document with `sito config migrate --from v1 --to v2 --backup`
  ```

- Unknown keys and tables are **errors**. There is no warn-and-default path.
- New installs use the 2.0 safe defaults (§4). Migrated v1 documents keep
  their v1 effective behavior unless the operator passes
  `--adopt-safe-defaults`.

The full field inventory is the checked-in
[`config-v1-to-v2-map.toml`](../crates/sito-core/config-v1-to-v2-map.toml). It is embedded in
the binary at compile time and drives both unknown-key rejection and the
migration. A unit test
(`config::tests::test_config_map_covers_every_serde_field`) fails when the map
and the serde schema diverge.

## 2. One validator

`Config::validate_full()` in `sito-core` is the single full validator.
`Config::validate()` remains as a compatibility alias that runs the same
rules. Every entry point reaches it:

| Entry point | Path |
|---|---|
| Startup (`sito`) | `Config::from_toml_str` → `validate_full` |
| `sito check-config` | `Config::from_toml_str` + `validate_typed_sections` |
| API write (`PUT /api/v2/config`) | `Config::from_toml_str` + `validate_full_config` |
| Backup restore | `Config::from_toml_str` + `validate_full_config` |
| HA apply | `Config::from_toml_str` + `validate_full_config` + restart rejection |
| File watcher / `POST /config/reload` | `Config::from_toml_str` + `validate_full_config` |

`validate_full` performs:

- the version check;
- every typed section's field validation;
- upstream-target syntax for `upstream.servers`, `upstream.per_domain[].servers`
  and `clients.entries[].upstreams`;
- `upstream.weights` / `upstream.per_domain[].weights` alignment (one entry per server when present) and bounds
  (`1..=100`; `0` is rejected rather than silently disabling a server);
- ACME domain normalization, duplicate detection and wildcard rejection;
- duplicate `dns.bind` addresses and listener port conflicts (DNS TCP
  listeners and the admin UI, plus ACME HTTP-01 vs the admin UI);
- an empty `server.data_dir`;
- unknown/removed keys in legacy raw sections (`[clients]`, `[rewrites]`,
  `[web]`, `[auth]`, `[stats]`, `[ha]`, `[integrations]`);
- `[integrations.lists]` category URLs/refresh values and
  `[integrations.mikrotik]` URL/interval;
- duplicate client entry names and per-client upstream targets.

The dependent-crate typed conversions (`sito-clients`, `sito-rewrites`,
`sito-ha`) run in `sito-api::config_validation::validate_typed_sections` after
the core rules. This is the same pipeline, not a second validator with a
different rule set.

## 3. Unknown keys and typos

Startup, `check-config`, API writes, restore and HA apply reject unknown keys
by default. This prevents a typo such as `[upsteam]` from silently reverting a
whole section to defaults.

```text
unknown configuration key 'upsteam' in [upsteam]: this key is not part of
config v2 and was rejected instead of being silently ignored.
```

Keys removed in v2 (for example `auth.admin_password_hash`,
`auth.tokens`, `integrations.mikrotik.token`) produce a different error that
says the key was removed and points at the replacement where one exists.

The only path that accepts unknown keys is migration with an explicit flag:

```bash
sito config migrate --from v1 --to v2 --backup --ignore-unknown-keys
```

Every dropped key is reported; it is never preserved and never silently
dropped.

## 4. 2.0 safe defaults

New installs (`Config::default()`) and `--adopt-safe-defaults` use these
values:

| Setting | 2.0 safe default |
|---|---|
| `web.bind` | `"127.0.0.1"` (loopback admin UI) |
| `filtering.fail_closed` | `true` |
| `web.metrics_auth` | `true` |
| `acme.allow_bootstrap_cert` | `false` |
| `upstream.allow_private_targets` | `false` |
| `auth.token_default_ttl_days` | `90` |
| `auth.token_max_ttl_days` | `365` |
| `stats.rollup_client_names` | `false` |
| `server.update_require_signature` | `true` |

Migration preserves v1 behavior by default. If a v1 document omits
`web.bind` (the key was optional in 1.9 and defaulted to `0.0.0.0`), migration
materializes `web.bind = "0.0.0.0"` and lists it in
`defaults_materialized`, so the admin UI stays reachable after the upgrade. An
explicit v1 bind is copied unchanged. Pass `--adopt-safe-defaults` to write the
loopback default instead; the report lists every changed field.

`dns.bind` remains `["0.0.0.0", "::"]`. The ADR-0011 ACL is additive and
behavior-preserving: a v1→v2 migration materializes
`clients.default_policy = "allow"` once and reports it in
`defaults_materialized`; it never writes deny, enables `allow_entry_ids`, or
invents allow rules. `--adopt-safe-defaults` does not change the ACL policy.
Only the first-boot wizard writes default deny. Keep the startup warning and
restrict the DNS ports with a host firewall until you opt in. Before downgrading
to an older 2.0 RC binary without ACL support, remove `clients.default_policy`
and `[clients.acl]` and re-run `check-config`.

## 5. Migration

```bash
sudo systemctl stop sito
sudo sito config migrate --from v1 --to v2 --backup
sudo systemctl start sito
```

`--from` and `--to` are explicit; only `v1` → `v2` is supported. The command:

1. parses the v1 document and rejects unknown keys unless
   `--ignore-unknown-keys` is given;
2. copies every known v1 key/value (behavior-preserving);
3. moves `[dns.tls]` to typed `[tls]`;
4. moves `[web] acme_*` to typed `[acme]` (an existing canonical value wins
   and the conflict is reported);
5. rewrites `stats.query_log_retention_days` →
   `stats.retention_days` and `privacy.anonymize_client_ip` →
   `privacy.anonymize_querylog`;
6. drops removed/dead keys and reports them;
7. writes `config_version = 2` and validates the result with the normal v2
   parser before it touches the file.

The original document is written atomically to `<config>.v1.bak` (mode
`0600`, original owner) when `--backup` is passed. If that file already exists,
a unique `.v1.bak.1`, `.v1.bak.2`, … suffix is used so an earlier rollback copy
is never overwritten. The migrated document is written the same way: a private
sibling, fsync, atomic rename, with the original owner, mode and extended
attributes restored before the rename. The parent-directory fsync is
best-effort, matching the other atomic writers. A non-root writer that cannot
preserve a different owner fails closed instead of transferring the file to
itself.

Rollback: restore the actual (possibly suffixed) newest `.v1.bak*` file **and**
the previous binary; downgrade is not supported in place.

`--json` prints the machine-readable report:

```json
{
  "from_version": 1,
  "to_version": 2,
  "moved": [
    { "from": "web.acme_enabled", "to": "acme.enabled", "reason": "..." }
  ],
  "removed": [
    { "from": "auth.admin_password_hash", "reason": "..." }
  ],
  "unknown_dropped": [],
  "defaults_materialized": ["web.bind"],
  "safe_defaults_applied": [],
  "warnings": []
}
```

The installer and the container entrypoint automate this migration for an
existing v1/unversioned `config.toml` before the database migration and server
start. They call the same migration path, write the 0600 `<config>.v1.bak`
(unique suffix if one already exists), validate the result with `check-config`,
and restore the original document on failure. The opt-outs are independent: the
installer's `--no-config-migrate` / container `SITO_NO_CONFIG_MIGRATE=1` fail
closed on v1, while `--no-migrate` / `SITO_NO_MIGRATE=1` control only the
statistics database. The CLI above remains the manual recovery path. The full
narrative migration guide is [`docs/2.0-migration.md`](2.0-migration.md).

## 6. Deprecated aliases (2.0 line)

These v1 spellings remain accepted in v2 and are rewritten by migration:

| v1 alias | v2 path |
|---|---|
| `[dns.tls] cert/key/sni_certs` | `[tls] cert/key/sni_certs` |
| `[web] acme_enabled` | `[acme] enabled` |
| `[web] acme_email` | `[acme] email` |
| `[web] acme_domains` | `[acme] domains` |
| `[web] acme_staging` | `[acme] staging` |
| `[web] acme_cache_dir` | `[acme] cache_dir` |
| `stats.query_log_retention_days` | `stats.retention_days` |
| `privacy.anonymize_client_ip` | `privacy.anonymize_querylog` |

They are removed in a later 2.0 release after the compatibility window.

## 7. Restart-only matrix (D11)

Some settings are read once at process start. An admin write that changes one
of them returns **409 Conflict** with `restart_required` and is **not
persisted**. Edit `config.toml` and restart, or use the installer.

`GET /api/v2/config/restart-required` on the canonical `/api/v2` API is a
read-only preview:

```json
{
  "restart_required_fields": [
    "server.role", "server.instance_name", "server.data_dir",
    "server.log_format", "auth", "web", "tls", "acme", "ha",
    "integrations"
  ],
  "message": "...",
  "apply_endpoint": "/api/v2/config"
}
```

| Field group | Why |
|---|---|
| `server.role`, `server.instance_name`, `server.data_dir`, `server.log_format` | Read once at process start; role/data-dir shape HA and runtime state. |
| `web.enabled`, `web.bind`, `web.port` | Admin listener is bound at startup. Other `[web]` keys are hot-applied. |
| `[tls]` / `[dns.tls]` | TLS acceptors are built at startup. Certificate *content* is hot-reloaded by the watcher; configured paths are restart-only. |
| `[acme]` / legacy `[web] acme_*` | ACME workers and cache are initialized at startup. |
| `[auth]` | The auth manager/session policy is created at startup. |
| `[ha]`, `[integrations]` | Replication and integration tasks are spawned at startup. |

The same matrix is used by:

- `PUT /api/v2/config` and backup restore (409, no persist);
- the HA slave apply path (409, ACK `applied: false`, no persist);
- `restart_required_fields()` for the file-watcher warning and reload report;
- the read-only preview endpoint.

The first-boot wizard is the one deliberate exception: it completes initial
configuration and reports restart-only fields instead of failing a fresh
setup. It still uses the same validator and matrix.

## 8. HA bundles

The HA sanitizer strips `[ha]`, secrets (`client_id_secrets`, legacy auth
verifiers, RouterOS credentials) and node-local identity. The sanitized
document is a normal v2 document: `Config::from_toml_str` accepts it, and the
node-local listener/TLS/ACME/web identity is restored before it is persisted.
The `sito-ha` round-trip tests cover this, including a v2 document with
removed legacy keys.

## 9. Extending the map

When you add a configuration field:

1. add the serde field to the Rust struct (typed sections get
   `#[serde(deny_unknown_fields)]`);
2. add a `[[field]]` entry to `config-v1-to-v2-map.toml` with the dotted path
   and status (`kept`, `deprecated` + `to`, `removed`, `dead`);
3. for a legacy raw section, add the path (including `[]` array markers and
   `*` map keys) so the walker accepts it;
4. add the field to `SCHEMA_FIXTURE` in `crates/sito-core/src/config.rs` so the
   drift test exercises it;
5. document it in `docs/configuration-reference.md`;
6. run `cargo test -p sito-core config_schema` and
   `cargo test -p sito-core test_config_map_covers_every_serde_field`.

Missing map entries fail CI; a field that is only in the map and not in the
schema also fails the fixture test.

## 10. Post-freeze additions and delivery notes

- `clients.trust_arp` is an optional v2 field with default `false` (added after
  the schema freeze). It opts into MAC-only ARP identity: an ARP-resolved MAC
  may match `$client`/rewrite-exception policy even when no entry lists it. ARP
  hostnames and other attributes stay untrusted; see
  [`docs/configuration-reference.md`](configuration-reference.md).
- The 2.0 fields are optional and live: `web.idempotency_enabled`
  (default `true`), `web.idempotency_ttl_hours` (default `24`, range `1`–`168`)
  and `web.idempotency_max_entries` (default `10000`, range `100`–`100000`)
  drive the API replay store; `stats.watermark_skip` (default `false`) gates
  the conservative dirty/no-rows retention guard (ADR-0013); discovery stays
  `MIN(ts)`, no speedup is claimed, and markers are written/cleaned regardless
  of the flag. `clients.entries[].upstream_weights` (target → `1`–`100`,
  default `1`, explicit > matching global server name > default) weights
  per-client scopes in config/REST. The web UI has no per-client weight editor.
  `ha.promotion.state_distribution` (default `"manual"`) selects HA
  distribution: `"public_artifacts"` enables phase-1 public state/certificate
  distribution (see the HA runbook §9), and `"encrypted_key"` adds the phase-2
  age/X25519 encrypted signing-key envelope (`distribution_recipient` on the
  master, `distribution_identity_file` on the candidate, optional
  `revoked_distribution_recipients`).
  `ha.promotion.candidate_node_id` names the single authorized recipient and
  `ha.promotion.candidate_fingerprint` binds that id to the candidate's
  authenticated mTLS client certificate. See
  [`docs/configuration-reference.md` §13](configuration-reference.md#13-ha--high-availability-masterslave-replication).
- `/api/v1` and its compatibility facade are absent: 2.0 removed v1, and
  `/api/v2` is the only administrative API, including
  `/api/v2/config/restart-required`.
- Installer/Docker `config.toml` auto-migration is delivered: both paths run
  the shared migration before the database migration/start (upgrades,
  reinstalls and preserved fresh installs), with a unique 0600 `.v1.bak` that
  keeps the original owner, a `check-config`-validated replacement that
  preserves owner/mode/xattrs, and full rollback. `--no-config-migrate` /
  `SITO_NO_CONFIG_MIGRATE=1` fails closed on v1 and is separate from the
  database `--no-migrate` / `SITO_NO_MIGRATE=1`. The tagged release-profile
  image and its live smoke passed in H10 run 47247375431; earlier local evidence
  covered a distroless `cc-debian13` runtime E2E with the candidate binary. The
  full narrative migration guide is
  [`docs/2.0-migration.md`](2.0-migration.md).
- The SQLite schema/PII migration is delivered: `sito db migrate` with a 0600
  backup and shared lock, fail-closed startup unless `SITO_DB_AUTO_MIGRATE=1`,
  and installer/container entrypoint migration before the new server starts
  (`--no-migrate`/`SITO_NO_MIGRATE=1` opts out).
