# sito 2.0.0

**Target release:** `2.0.0` (release date pending; the `v2.0.0` tag has not
been created).

**Status: final release-notes text for the 2.0.0 feature set at `a9b0928`
(the final 2.0.0 runtime tree, T0–T17/H4).** The `v2.0.0` tag is not created
and no 2.0.0 stable artifact is published by this document. Evidence recorded at
`39ba6da`/`a8ac3a3`/`ec66274` is **historical** for the pre-deferred tree and is
labeled as such below. The final gates (CI full, H1 fuzz,
H7/H8/installer/archive/root-HA E2E and bench) are **pending T15** on
the final post-T17 code SHA; the H4 update was delivered at `a9b0928`; the
fresh H2 soak also starts on that SHA and is
recorded by T15. The
tagged release workflow and `latest` move are the H10 step. The
published stable line remains **1.9.5** until that tag is published.

- **Source:** `v2.0.0` (tag pending; workspace reports `2.0.0`)
- **Config schema:** v2 only (`config_version = 2`); a v1 file must be migrated
- **Database:** statistics schema v2; explicit/opt-in `sito db migrate`
- **HA:** protocol v2; a coordinated cluster upgrade is required
- **API:** `/api/v2` only; `/api/v1` returns 404
- **Platform:** Linux is the supported production/test platform; macOS is
  development-only and not CI-covered; Windows is unsupported

## Highlights

- DNSSEC chain/delegation/NSEC3 validation with a shared per-query deadline and
  a fail-closed strict mode.
- Budgeted filter parsing/compilation, validated rewrites, group snapshots that
  never silently disappear, and a documented precedence matrix.
- Strict client MAC identity, ARP-aware cache invalidation, schedules, safe
  search and curated-list status/refresh operations.
- Pre-body transport admission, TLS manager-set reloads, QUIC connection
  lifetimes and visible encrypted-listener bind failures.
- Upstream bootstrap/probe SSRF checks, DoH path/proxy/ALPN correctness and
  per-attempt RTT/error metrics with stale-series pruning; optional weighted
  `load_balance` selection (global, per-domain and per-client config weights;
  per-domain editable through the REST DTO/upstream page, per-client through
  config and the client DTO).
- Client-neutral response shaping, cache status/AD sanitization, TTL
  re-clamping (including warm lazy re-clamping for a live TTL-only cache apply)
  and per-transport oversize truncation.
- HA protocol v2 with signed config digest/signing-key fingerprint, explicit v1
  rejection, truthful publish outcomes and bounded queues/history.
- HA pushes merge the live node-local configuration under the shared apply lock,
  so a concurrent node-local edit is never silently overwritten; the slave
  DNS/ACL gate is covered by a real `DnsListenerManager`/UDP-socket test
  (unprovisioned/invalid-ACL states bind no listener and stay closed on an
  unbound port; the first watermark opens the gate; restart restores it).
- Opt-in HA automatic promotion (ADR-0010, default `false`): witness lease,
  pre-publish quiesce, hello-only reconciliation, durable self-fencing,
  `promotion` status, bounded-label metrics/audit events and the local
  `confirm-promotion`/`clear-fence` CLI. Offline Ed25519 signing-key rotation
  and term-only witness recovery are documented in the HA runbook.
- Opt-in HA automatic distribution (ADR-0010 update): phase 1
  (`state_distribution = "public_artifacts"`) sends the candidate the signed
  public state projection plus public certificate/CA material over the
  authenticated replication channel and stages the leaf for the future server
  role; the operator still provisions the master TLS private key and points the
  promoted listener at the staged certificate. Phase 2 (`"encrypted_key"`) adds
  the age/X25519-encrypted Ed25519 signing-key envelope addressed to the
  candidate's operator-provisioned `distribution_recipient`, with a `0600`
  identity file on the candidate and `revoked_distribution_recipients` for
  rotation. Both are disabled by default (`"manual"`).
- Self-service password/2FA for every role; session-bound re-authentication for
  sensitive Admin mutations; bounded Argon2 work; account-wide authenticated
  API rate limits.
- Optional `Idempotency-Key` replay for a narrow non-secret allowlist (`PUT
  /api/v2/config`, rewrites create/update/delete, client-group create/update),
  with a separate `0600` `idempotency.db`, TTL/count bounds, bounded periodic
  cleanup and a durable `unknown` marker for handler `5xx`/`429` or
  completion-store failures. A handler `5xx`/`429` is returned unchanged on the
  first response; only a retry with the same key is `409 unknown`. Filter-list,
  upstream-test, token/user and authentication flows are excluded.
- OpenAPI security/tag/path coverage, fail-closed config apply, `no-store` API
  responses, WebSocket Origin checks, Viewer URL redaction and a hardened
  updater (systemd/Docker refusal, locking, rollback, signature policy).
- Bounded stats retention, keyed rollup PII hashing, live-tail clone gating and
  a cached dashboard aggregate; explicit schema/PII migration with a `0600`
  backup and fail-closed startup. Query-log cursors are tamper-evident:
  HMAC-SHA256-16 over the version/position/filter payload, keyed by a `0600`
  `<data_dir>/querylog_cursor.key`; v1 cursors and keys replaced between starts
  fail closed on the next start with `400`/restart from the first page.
- ADR-0011 default-deny DNS client ACL for fresh wizard installs, with
  compatibility `allow` for upgrades/headless installs, hot reload and HA
  provisioning/capability gates.
- Embedded, release-bound HostlistsRegistry catalog with a pinned SHA-256;
  catalog metadata is never fetched at runtime.
- Loopback-admin Compose, hardened systemd unit, atomic installer rollback and
  capability-preserving updates.

## Breaking changes

Read the full [migration guide](2.0-migration.md) and its
[breaking-change index](2.0-migration.md#3-breaking-change-index). The final
index is BC-1 through BC-12:

| ID | Change |
|---|---|
| BC-1 | Config v2 is required; unknown keys/tables are rejected and v1 must be migrated |
| BC-2 | Safer new-install defaults; migrated v1 files stay behavior-preserving unless `--adopt-safe-defaults` is passed |
| BC-3 | Admin writes to restart-only fields return `409` and persist nothing |
| BC-4 | `/health` is a generic 200/503 probe; details move to authenticated status endpoints |
| BC-5 | RouterOS is an optional crate; unverified leases never grant client identity |
| BC-6 | Internal workspace Rust APIs changed (source-breaking; see the public API diff) |
| BC-7 | HA protocol v2 is incompatible with v1 peers/state; coordinated cluster upgrade required |
| BC-8 | The WebSocket `?token=` credential is removed; use the session cookie or Bearer |
| BC-9 | Updater/validation strictness: no in-app update under systemd/Docker, signature policy, stricter MAC/rewrite/upstream/filter bounds |
| BC-10 | Client-visible `/api/v2` REST contract: v1 gone, cursor query-log pages, `/upstream/config` 308 alias, new auth/error statuses |
| BC-11 | Statistics schema v2 with explicit/opt-in forward-only migration; startup fails closed on an unmigrated database |
| BC-12 | Fresh wizard installs start with a default-deny client ACL; upgrades/headless installs keep `allow` |

## Upgrade

1. Back up the whole data directory and `config.toml` (including `users.toml`,
   `totp.key`, `stats.db`, `stats-salt`, `querylog_cursor.key`, ACME material
   and HA state/watermark).
2. Stop the service.
3. Migrate the config. The installer and container entrypoint do this
   automatically before the database migration/start (0600 `.v1.bak`,
   `check-config`, rollback on failure). For a manual install, run and review:

   ```bash
   sudo sito config migrate --from v1 --to v2 --backup --config /etc/sito/config.toml
   sudo sito check-config --config /etc/sito/config.toml
   ```

4. Migrate the statistics database, or opt in to startup migration:

   ```bash
   sudo sito db migrate --config /etc/sito/config.toml --dry-run
   sudo sito db migrate --config /etc/sito/config.toml
   # or: SITO_DB_AUTO_MIGRATE=1
   ```

   Startup fails closed by default when `stats.db` is still schema 1. Installer
   and container upgrades run both the config auto-migration and the explicit
   `sito db migrate` step before the new server starts.
5. Start 2.0 and verify DNS, `/health`, and authenticated `/api/v2/status`.
6. HA only: follow the coordinated v1→v2 procedure in
   [`docs/runbook-ha.md`](runbook-ha.md#7-ha-protocol-v2-upgrade-and-downgrade).
   Move the v1 `ha_state.toml`/`ha_watermark.toml` aside after backing them up;
   v1 state is refused by design.

### Installer and containers

The installer resolves the latest **stable** release by default. The published
stable tag and Compose pin stay on `1.9.5` until the final `v2.0.0` tag moves
them; this document does not move `latest` or publish a 2.0 image. Once
`v2.0.0` is published, install it with its explicit version/tag (and pin the
digest for production):

```bash
SITO_VERSION=2.0.0 bash contrib/install.sh
SITO_IMAGE=ghcr.io/kubaeror/sito-dns:2.0.0 docker compose up -d
```

The shipped `docker-compose.yml` remains pinned to `1.9.5` until the release
manager's final-tag step. On an upgrade, reinstall or a fresh install that
preserved a config, both the installer and the container entrypoint migrate an
existing v1 `config.toml` before the database migration/start: v2 is a no-op,
v1 gets a unique 0600 `<config>.v1.bak` that keeps the original owner and a
`check-config`-validated v2 replacement that preserves owner/mode/xattrs, and
any failure restores the original config (the installer also restores the
previous binary). `--no-config-migrate` and `SITO_NO_CONFIG_MIGRATE=1` fail
closed on v1; the database `--no-migrate`/`SITO_NO_MIGRATE=1` remains
database-only. The tagged release-profile image remains H10; a distroless
`cc-debian13` runtime E2E with the locally built candidate binary passed.

## Rollback

- Keep the previous binary/container tag and the pre-upgrade data/config backup.
- A 2.0 config is not readable by 1.9.x; restore the actual (possibly suffixed)
  newest `config.toml.v1.bak*`.
- Statistics schema v2 is additive and a 1.9.5 binary can still open a migrated
  data directory, but the migration itself is forward-only: for the exact
  pre-migration state, restore the `stats.db.v<found>.bak` snapshot before
  starting the old binary. Anonymization has no inverse; keep a
  pre-anonymization copy.
- HA v2 is not rollback-safe in place: restore the pre-upgrade
  `ha_state.toml`/`ha_watermark.toml` and certificates before starting a v1
  binary.

See [migration §10](2.0-migration.md#10-rollback-and-known-issues) for the full
rollback procedure.

## Verification and release evidence

The hand-off for the current tree is recorded in
[`docs/release-verification.md`](release-verification.md) and the
[claim matrix](2.0-claim-matrix.md). Historical evidence is labeled; no
final-gate evidence is claimed green before T15 records it; H3/H6 are
acceptance/static rows and B6 is pre-HA-only delivered evidence.

| Evidence | Status |
|---|---|
| Final CI full gate (final post-T17 SHA; all-features/default/no-HA, fmt, clippy, deny, docs) | **PENDING — T15** — must be re-run on the final post-T17 SHA |
| Historical pre-deferred workspace gate at `ec66274` | **HISTORICAL** — runtime `39ba6da`, version `a8ac3a3`; all-features 65 suites, **2,469 passed / 0 failed / 5 ignored**; default **2,229 / 0 / 5**; no-HA `sito-api` **371 passed**. Not evidence for `a9b0928` |
| H1 24-hour fuzz | **PENDING on the final post-T17 SHA** — historical green at `39ba6da` ([run 45922217501](https://github.com/kubaeror/sito-dns/actions/runs/45922217501), 25/25 jobs, 17,281 s per shard, zero crash artifacts); must be re-run |
| H2 7-day live soak | **PENDING — T15** — the 2026-11-28 `9d78f47` attempt was interrupted by a host shutdown after ~8 minutes (not a continuous soak); a fresh final soak starts on the final post-T17 code SHA, with T15 recording the exact start/window |
| H3 DNAME acceptance | **GREEN — accepted fail-closed** — P1-1 accepted; `test_dname_unknown_rdata_fails_closed` present; owner DNSSEC maintainer, re-review by 2027-01-31 |
| H4 security review | **DELIVERED at `a9b0928`** — historical sign-off at `39ba6da` (docs `6ebabbc`) recorded no open P0 and only R-1 DNAME as an accepted P1; the final update at `a9b0928` fixed the Important finding in `78fc832` and has no open Critical/Important |
| H6 version bump | **GREEN — `2.0.0`** — workspace/OpenAPI report `2.0.0` (historical bump `a8ac3a3`); OpenAPI snapshot test is re-run in CI |
| H7 upgrade E2E, H8 Docker E2E, installer and archived installer E2E | **PENDING — T15** — historical results were green on the pre-deferred tree only |
| Root-gated HA ownership | **PENDING — T15** — historical local lane passed exactly 1 test; the final local/hosted run on the final post-T17 SHA is still required |
| Thresholded benchmark gate | **PENDING — T15** — one comparison on the final post-T17 SHA; historical [run 45998874503](https://github.com/kubaeror/sito-dns/actions/runs/45998874503) on `119e98b` |
| H10 tagged release workflow | **PENDING — not run** — no `v2.0.0` tag, no stable 2.0 image/release, `latest` still 1.9.5 |
| E4 per-architecture image scan | **Implemented and policy-tested; tag-time run pending** — the real scan runs in the tagged `docker-build-push` job (H10) |
| E5 root-gated HA ownership lane | **Implemented; GitHub-hosted run pending** — the hosted run is required on the final commit (H10) |
| Image signature/SBOM/attestation and live image smoke | **PENDING — not run** — produced only by the tagged `docker-build-push` job (H10) |
| OpenAPI snapshot | `docs/openapi.json` reports `info.version = 2.0.0`; the contract/snapshot test is run on the final post-T17 SHA as part of T15 |
| Docs truth checks | Internal link check (84 files), config reference (199 keys), 12 BC IDs, 823 test-matrix names and the catalog check pass on this tree |

A crash or timeout in H1/H2, a red current-tree gate or H10 release workflow, a
missing E4/E5 hosted run or image signature/live smoke, or any stale claim above
is a release blocker. Do not move `latest` or publish 2.0.0 before the remaining
rows pass.

## Known issues and accepted residuals

- **DNAME (P1-1)** remains a documented DNSSEC residual; `validate`/`strict`
  fails closed with SERVFAIL/AD=0. Accepted for 2.0.0 with owner DNSSEC
  maintainer and re-review by 2027-01-31 or a hickory upgrade.
- **Maintained external parental/service data** is deferred. The bundled
  `adult`/`gambling` and service lists are minimal fallbacks; use
  `[integrations.lists]` for broader coverage.
- **Per-client scoped upstream weights** are config/REST-only in 2.0: the
  `/api/v2/clients` DTO and config file support `upstream_weights` (explicit >
  matching global server name > default 1), but the web UI client form has no
  weight editor. Global and per-domain weights are editable through the REST
  DTO and the upstreams page.
- **Idempotency replay is per-node.** `idempotency.db` is not replicated and is
  not part of the HA bundle. A failover between a committed mutation and its
  retry can lose the replay record, so the retry may execute again; re-read the
  resource or use conditional requests when that window matters. The durable
  `unknown` marker prevents re-execution after a local handler `5xx`/`429` or
  completion failure, but it expires at the original creation TTL
  (`web.idempotency_ttl_hours`, never extended by the transition).
- **`stats_watermark` is diagnostic (B7).** Retention writes it for progress
  diagnostics/v1.9 compatibility, but no production path reads it to skip rows.
  Backdated rows re-aggregate on the next sweep.
- **Query-log anonymization is forward-only** for the live writer; existing
  detailed rows are rewritten only by the explicit offline
  `sito db anonymize --all`.
- **1M-row/90-day capacity tests** are gated release evidence, not default CI.
  All four passed on the integrated tree at `84eb87a` on 2026-11-28: steady
  90-day retention 2.0-3.1 s/49 chunks, `keep_aggregates` clear 36.1-74.2 s/
  2,124 chunks, full 1M backlog 37.3-75.4 s/2,172 chunks, 100k anonymize
  5.9-7.7 s/100 chunks, and peak RSS 18.6-34.2 MiB. The dense flag-on run had
  2,172 chunks and zero skipped hours; `stats.watermark_skip` stays `false` and
  no speedup is claimed. See
  [capacity evidence](release-verification.md#capacity-evidence-b6).
- **macOS `pktinfo`/`getifaddrs` paths** are compile-gated but not CI-covered;
  Linux is the tested production platform.
- **Image scanning** fails only on fixed HIGH/CRITICAL findings; unfixed
  findings are reported but non-blocking. The scan itself is per-architecture.
- **In-app and CLI updates share one lock.** The updater serializes applies
  with an in-process mutex and a cross-process `flock` on a `0600`/`O_NOFOLLOW`
  lock file in the data directory (`UpdateLock::acquire`), and both the API and
  CLI `apply_update` acquire it before network work. A concurrent apply gets
  `UpdateInProgress`/`409`; the CLI is serialized against a running server.
- **H1, the fresh H2 soak and the current-SHA gates are pending T15.** The historical H1 run
  covers `39ba6da` only. The 2026-11-28 H2 attempt on `9d78f47` was interrupted
  by a host shutdown after about 8 minutes and is not a continuous soak; its
  CSV will be superseded by a fresh run that starts on the final post-T17 code
  SHA and is recorded by T15. This
  note does not claim a clean soak, the `v2.0.0` tag, the published image, or
  the tagged release workflow.

## Monitoring

After publishing, follow the 24–72 hour
[post-release monitoring](release-verification.md#post-release-monitoring-first-2472-hours)
checklist: DNS availability, DNSSEC bogus rate, ACME renewal, HA
`protocol_mismatch`/divergence/queue state, filter zero-yield/reload status,
error/429/503 rates and query-log drops. Keep the rollback backup ready.
