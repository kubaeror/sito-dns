# Release and container image verification

This page is the explicit gate checklist for the published `v2.0.1` patch and
`v2.0.0` releases, with the commands to verify a published release and image.
The
[2.0 release gate checklist](#20-release-gate-checklist) names every gate, its
workflow or lane, the required evidence, the pass condition and the release
candidate at which it must be green; the sections after it hold the exact
commands and expected output. Releases are triggered by pushing a `v*` tag;
`workflow_dispatch` publishing is intentionally not supported.

## Published 2.0.1 patch release (2026-12-04)

**Status: PUBLISHED.** The
[`v2.0.1` GitHub release](https://github.com/kubaeror/sito-dns/releases/tag/v2.0.1)
is public and the repository latest, published `2026-12-04T10:50:10Z` (not a
draft, not a prerelease). The annotated tag `v2.0.1` peels to
`7872ccc6f9945cfc3327665a332cdffe6f51c84b` (`7872ccc`); `main` is
`198b50ef27655e063931c7042161e98f06f0d370` (the merge of PR #36). The runtime
source remains `c4833dc` and the workspace version is `2.0.1`. 2.0.1 changes
the checked-in Compose image pins, release metadata and the published runtime
base; there are **no resolver, API, configuration, database or HA behavior
changes**.

| Evidence | Record |
|---|---|
| Tagged release workflow (H10) | **SUCCESS — [run 47318101852](https://github.com/kubaeror/sito-dns/actions/runs/47318101852)**: verify tag/release gate, three builds, SBOM/stage, artifact E2E, multi-arch image build/scan/sign/SBOM/attestation/live smoke, publish |
| Hosted root-gated HA (E5) | **SUCCESS — [run 47320021140](https://github.com/kubaeror/sito-dns/actions/runs/47320021140)** on `7872ccc` |
| Image | `ghcr.io/kubaeror/sito-dns@sha256:7302d60e5530c0f5d72b1aade7ffe13e45eafe1e573a4c75b924f6f35fb3f9af`; the version (`2.0.1`), minor (`2.0`) and `latest` tags all resolve to it. `2.0.0` remains `sha256:7521210792591b7582f3700496a18c73e1c345854f7062f5e28b2e89bad75ccb`; `1.9.5` remains `sha256:440e881c2d0bc8c814ad4a0210501bd9e7e361a08a9483326c38ca11cb5bf77e` |
| Platforms and attestations | `linux/amd64`, `linux/arm64`, `linux/arm/v7` plus attestation manifests |
| Scan | Trivy 0.67.0 with `--severity HIGH,CRITICAL --ignore-unfixed`: **0 HIGH/CRITICAL on all three platforms** |
| Signature, provenance and SBOM | Cosign keyless signature verified; SLSA provenance and SPDX SBOM attestations present |
| Live smoke | Image runs `sito 2.0.1`; `config.toml` valid; DNS `smoke.test` answered; `/api/v2/status` returned a real-auth 401; `/api/v1/status` 404; fresh stats schema v2; healthcheck healthy |
| Release assets | Uploaded `2026-12-04T10:46Z`: three signed archives (`.sig`/`.pem`/`.sha256`), `SHA256SUMS` and `sito.spdx.json` |
| GitHub release pointer | `v2.0.1` is not a draft, not a prerelease, and is the repository latest |

The Compose files on `main` pin `ghcr.io/kubaeror/sito-dns:2.0.1` in both
`docker-compose.yml` and `docker-compose.ha.yml` (including the commented
optional second slave).

### Runtime base

The 2.0.1 image is built on digest-pinned `debian:13.8-slim`
(`sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`)
with `apt-get update && apt-get upgrade`, and runs as nonroot uid/gid 65532.
The artifact-E2E runtime pin is aligned with that base, and QEMU was added to
the release and container builds for the ARM base upgrade. The image has the
same entrypoint, healthcheck, ports and `/var/lib/sito` volume as 2.0.0, but it
is larger and includes a shell (it is no longer distroless). There are no
resolver/API/config/DB/HA behavior changes.

### 2.0.1 release incident: distroless libssl scan failure

The first H10 run
[47304618259](https://github.com/kubaeror/sito-dns/actions/runs/47304618259)
on tag `v2.0.1` at `c9910a6` failed at "Scan the published image for
vulnerabilities". Trivy's refreshed database marked the distroless
`cc-debian13` base's `libssl3t64` 3.5.9 HIGH findings as fixed
(`3.5.10-1~deb13u1`), and the distroless tag had no newer digest. The image push
step had already published the version (`2.0.1`), minor (`2.0`) and `latest`
tags to
`sha256:dde46638d0a79c953d3c6ac1ae9bd380c4901f4d2f2bdf31e782879736ada58b`
before the scan, so all three pointed at that vulnerable image until the
successful rerun; the GitHub release stayed a draft. PR #36
([#36](https://github.com/kubaeror/sito-dns/pull/36)) fixed the base,
artifact-E2E pin, QEMU setup, docs and a stale release-workflow check, and was
merged as `198b50e`. The tag was force-moved to `7872ccc`; the H10 rerun
succeeded and repointed all three tags to `sha256:7302d60e...`. Do not describe
this release as a clean first attempt.

H2 remains the **2026-12-03 release-owner waiver, not green**; no continuous
soak is claimed. H4 remains **PASS WITH RESIDUALS**. H1/H2 were not rerun for
2.0.1 because the runtime source is unchanged from 2.0.0.

## Published 2.0.0 release (2026-12-04)

**Status: PUBLISHED.** The
[`v2.0.0` GitHub release](https://github.com/kubaeror/sito-dns/releases/tag/v2.0.0)
is public and was the repository latest at publication, published
`2026-12-04T02:04:23Z`. The
annotated tag `v2.0.0` (`4c84cfc`) points at
`f1d5c0a01944a4ad201310d9f69caf77aa05dc50` (`f1d5c0a`); `main` is `2446053`
(the merge of PR #33). The runtime source is `c4833dc`; `f1d5c0a` changes only
the artifact-E2E runtime pin, and `9bc224f` changes only the distroless base
digest.

| Evidence | Record |
|---|---|
| Tagged release workflow (H10) | **SUCCESS — [run 47247375431](https://github.com/kubaeror/sito-dns/actions/runs/47247375431)** on `v2.0.0`/`f1d5c0a`: verify tag/branch, three builds, SBOM/stage, artifact E2E, multi-arch image build/scan/sign/SBOM/attestation/live smoke, publish |
| Hosted root-gated HA (E5) | **SUCCESS — [run 47248855337](https://github.com/kubaeror/sito-dns/actions/runs/47248855337)**, `root-ownership` on `f1d5c0a` (1m54s) |
| Image | `ghcr.io/kubaeror/sito-dns@sha256:7521210792591b7582f3700496a18c73e1c345854f7062f5e28b2e89bad75ccb`; `2.0.0` remains this digest. At publication, `latest`, `2.0.0` and the then-current minor tag `2.0` resolved to it. `1.9.5` remains `sha256:440e881c2d0bc8c814ad4a0210501bd9e7e361a08a9483326c38ca11cb5bf77e` |
| Platforms and attestations | `linux/amd64`, `linux/arm64`, `linux/arm/v7` plus attestation manifests |
| Release assets | Three signed archives (`.sig`/`.pem`/`.sha256`), `SHA256SUMS` and the `sito.spdx.json` SBOM |
| GitHub release pointer | `v2.0.0` is not a draft, not a prerelease, and was the repository latest at publication |

Current 2.0.1 state: `latest`, the version tag `2.0.1` and the moving minor tag
`2.0` all resolve to
`sha256:7302d60e5530c0f5d72b1aade7ffe13e45eafe1e573a4c75b924f6f35fb3f9af`,
and `v2.0.1` is the repository latest. Use the
[2.0.1 verification section](#published-201-patch-release-2026-12-04) for
current-release checks.

### Release incident: the first H10 attempt was not clean

The first H10 run
[47232423549](https://github.com/kubaeror/sito-dns/actions/runs/47232423549)
on the then-tag candidate `efc03b3` failed in `docker-build-push`: the
digest-pinned Trivy scan found `libzstd1` HIGH CVE-2026-124851 (fixed in
`1.5.7+dfsg-1+deb13u1`) in the distroless base. The image push step had already
published the version and `latest` tags before the digest scan ran, so those
tags pointed at the vulnerable digest until the successful rerun replaced them;
`publish-release` was skipped and the GitHub release remained unpublished.
`9bc224f` refreshed `Dockerfile.release` to distroless base digest
`29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2`; `f1d5c0a`
aligned the artifact-E2E runtime pin with that Dockerfile after the
intermediate attempts on `9bc224f` failed the runtime-image check. The final
run 47247375431 passed every job and republished the tags to
`sha256:7521...`. Do not describe this release as a clean first attempt: the
CVE and the pre-scan tag push are part of the record.

## 2.0.0 hardening wave

The 2026-11-29 architecture/debt audit found two release-blocking consistency
bugs and several fix-soon runtime defects in the `a9b0928` tree. Plan A fixed
them without changing `/api/v2`, `config.toml`, the stats schema or the HA
protocol. The final runtime is
`c4833dc20afba8c4d4239997124e1ea59a68c436` (`c4833dc`); the published tag
`v2.0.0` points at `f1d5c0a`, and the final runtime is `c4833dc`. Earlier
`a9b0928`/`58d6956` evidence and the intermediate `2695c5e` candidate are
historical and do not cover the final tree. The release is published; this page
now records the delivered evidence and the procedure for the next release.

| ID | Audit finding | Fix (commit) | Regression evidence |
|---|---|---|---|
| B1 | A scoped client with `use_global_upstreams = false` silently fell back to the global upstream when its generation map lacked the key (policy bypass during apply) | fail closed before cache/upstream (`99b6268`) | `test_scoped_client_with_missing_generation_map_servfails_without_global_upstream` |
| B2 | The HA bundle used raw `config.toml` even when it differed from the live config, and an unparseable `[ha]` section silently disabled the known-secret scan | exact live-config equality + propagated secret parse (`3cc3a65`, compile fix `6677eba`) | `test_bundle_rejects_raw_toml_that_differs_from_live_config`, `test_publish_bundle_propagates_unparseable_ha_section` |
| B3 | Coordinator and promotion state loaders validated different subsets of `ha_state.toml` (3 of 6 identity/mismatch cases missed) | shared `state_validation` (`d23cb2c`) | `test_ha_state_loaders_reject_foreign_cluster_node_and_key` |
| B4 | HA state/certificate writes were not uniformly atomic or symlink-safe | shared private-file writer (`27b13b4`), owner preservation and best-effort post-rename fsync (final-review fix wave) | `test_private_file_write_is_atomic_and_rejects_symlink`, `test_private_file_write_leaves_no_partial_target`, `test_private_file_write_preserves_current_owner`, `test_private_file_write_preserves_foreign_owner_as_root`, `test_private_file_write_reports_success_when_post_rename_fsync_fails` |
| S1 | A partially started listener generation leaked bound ports and worker handles before revert; UDP workers could leak when a later worker failed | drain partial listeners (`148f97b`), pre-bind all UDP workers (`b33c60e`) | `test_partial_listener_start_cleans_up_before_revert` |
| S2 | The file watcher could apply restart-only or fenced/shared HA changes | watcher gates (`bebcc66`, node-local watcher test `3e37510`) | `test_config_document_event_rejects_restart_only_and_fenced_changes` |
| S3 | The apply lock was released before publish/rollback; reload could apply restart-only (and mixed hot) fields to the live snapshot | lock scope (`9fb9f14`), validate parsed document first (`28d2958`), fail-closed restart-only/mixed reload (`55194f8`, H4 delta fix wave, R-24) | `test_reload_holds_apply_lock_across_publish_and_rollback`, `test_reload_restart_only_applies_nothing_and_skips_publish`, `test_reload_mixed_restart_and_hot_changes_apply_nothing_and_skip_publish`, `test_reload_rejects_invalid_restart_only_value` |
| S4 | A resize racing a flush/invalidation could resurrect removed entries | maintenance epoch + swap lock (`6b207b3`) | `test_flush_during_resize_does_not_resurrect_entries` |
| S5 | A failed watermark write left the pushed config live and could ACK/serve it | restore previous apply or mark `ha_watermark_diverged` (`ecc0bed`, harness/guard `431d510`) | `test_watermark_failure_does_not_leave_pushed_config_live`, `test_restore_refusal_marks_degraded_and_does_not_ack` |
| S6 | A persist failure plus rollback failure stayed hidden instead of marking readiness not-ready; an oversized-bundle rollback failure could still claim the previous config was active | `config_divergence` readiness/problem (`66f390c`), oversized persist/reload/watcher divergence (final-review fix wave) | `test_persist_rollback_failure_marks_readiness_not_ready`, `test_oversized_bundle_rollback_failure_marks_readiness_not_ready`, `test_oversized_watcher_apply_rollback_failure_reports_divergence`, `test_reload_oversized_rollback_failure_reports_divergence` |
| S7 | The idempotent generation-conflict `409` told clients to retry the same key forever | terminal-key wording + docs alignment (`66f390c`) | `test_generation_conflict_idempotency_is_terminal_and_documented` |
| Truth | `ha_publish.status = "not_published"` was undocumented; a no-HA restart-only reload claimed an HA publish it could not make; a mixed hot+restart-only document applied hot fields the master could not publish | model/OpenAPI and API/release docs (final-review fix wave); fail-closed restart-only/mixed reload (`55194f8`, H4 delta fix wave, R-24); the response omits `ha_publish` when no active coordinator exists | `test_reload_restart_only_applies_nothing_and_skips_publish`, `test_reload_mixed_restart_and_hot_changes_apply_nothing_and_skip_publish`, `test_reload_restart_only_without_coordinator_omits_ha_publish` |
| Retry | A background HA publish retry could publish a stale snapshot behind a concurrent config apply | per-attempt apply lock in `schedule_publish_retry` (`a6ce6fe`, H4 delta fix wave, R-25) | `test_publish_retry_waits_for_apply_lock` |
| Gate | The function-size gate skipped signatures containing `[u8; 32]` | top-level terminator scan (`8d6c214`) | `python3 scripts/test_rust_size.py` |
| Hygiene | Subscription client failures were masked; test crypto helpers could leak; runtime panic paths and wildcard `unreachable!` arms remained | surfaced errors/test-util gate (`333950e`), fail-closed panic replacements (`526352c`), dependencies/release features (`173853a`, `06568e9`) | focused suites plus `cargo deny`/feature gates |
| Dedup | API/UI, test fixtures/CI and CLI repeated construction and checks | `1b275af`, `ba464e6`, `2695c5e` | task suites; see [test harness](test-harness.md) |

**Final evidence status on `c4833dc`.** Every pre-tag and tag-time gate is
closed on the published release except H2, which the release owner explicitly
waived on 2026-12-03. The waiver is not a green soak: the H2 record is an
invalid continuity run and no continuous-soak claim is made. The tag-time H10,
E4, E5, image signature/SBOM/attestation, live image smoke and `latest` rows are
recorded in [Published 2.0.0 release](#published-200-release-2026-12-04).

| Evidence | Final status on `c4833dc` | Record |
|---|---|---|
| Hardening runtime | **FROZEN — `c4833dc`** | Tasks 1–18 plus the R-24/R-25 H4 delta fixes; the published tag `v2.0.0` points at `f1d5c0a` (artifact-E2E runtime pin) |
| Local full gate | **PASS** | `cargo fmt --all --check`; `check-file-size.sh`; `check-function-size.sh`; clippy all-targets/all-features `-D warnings`; all-features **66 suites, 2722 passed / 0 failed / 6 ignored**; default **66 suites, 2454 / 0 / 6**; no-HA `sito-api` **428 / 0**; `cargo deny check`; docs checks. Log `/tmp/opencode/final-gate-c4833dc.log` |
| Final CI full gate | **PASS — [run 46508127284](https://github.com/kubaeror/sito-dns/actions/runs/46508127284)** | SUCCESS, 20 jobs, 0 failures, head `c4833dc` |
| H1 24-hour fuzz | **PASS — [run 46508137849](https://github.com/kubaeror/sito-dns/actions/runs/46508137849)** | SUCCESS, 1 matrix-prepare + **25/25 fuzz shards**, `fuzz_seconds=17280` each, zero crash artifacts (failure-only artifact API `total_count=0`) |
| H2 live soak | **WAIVED by release owner on 2026-12-03 — NOT GREEN** | Invalid continuity: 2894 rows, span 3.002 days, gaps **38,983 s** and **46,912 s**, 2 bad rows; host power-offs at `2026-11-30T21:41Z` and `2026-12-02T23:41Z`. Evidence archived at `/home/ubuntu/sito-soak/evidence-c4833dc-invalid-host-poweroff/`; no continuous soak claim |
| Upgrade/installer/Docker E2E | **PASS** | installer `installer E2E OK`; migration `PASS: 1.9.5 data-dir migration and rollback acceptance`; archived installer `PASS: real archived 1.9.5 installer upgrade, migration and rollback`; Docker `docker upgrade E2E OK (sito:1.9.5 -> sito:phase3 -> rollback)`; root HA `1 passed; 0 failed` (`test_m8_root_owned_key_chown_activates_ha`); batch log `/tmp/final-e2e-c4833dc.log` |
| Thresholded benchmark | **PASS — [run 46508132385](https://github.com/kubaeror/sito-dns/actions/runs/46508132385)** | SUCCESS, head `c4833dc`, 34 benchmarks, 50% tolerance, `all benchmarks are within tolerance` |
| H4 delta security review | **PASS WITH RESIDUALS** | R-24 fixed `55194f8`, R-25 fixed `a6ce6fe`; R-26/R-27/R-28 accepted/2.1; see [security review §13](phase3-security-review.md#13-residual-risk-register) and [debt register §7.1](2.1-architecture-debt.md#71-h4-delta-findings-fixed-in-this-wave). The prior H4 at `a9b0928` is historical |
| Root-gated HA ownership (local) | **PASS** | `1 passed; 0 failed` for `test_m8_root_owned_key_chown_activates_ha` on `c4833dc` |
| Hosted root-gated HA ownership (E5) | **PASS — [run 47248855337](https://github.com/kubaeror/sito-dns/actions/runs/47248855337)** | `root-ownership` on `f1d5c0a`, 1m54s |
| H3 DNAME acceptance | **UNCHANGED — accepted residual** | R-1 is a separate accepted P1; it is not a hardening gate |
| H10 tag/release | **PUBLISHED — [run 47247375431](https://github.com/kubaeror/sito-dns/actions/runs/47247375431)** | SUCCESS on `v2.0.0`/`f1d5c0a`; GitHub release `v2.0.0` public and the repository latest at publication (`2026-12-04T02:04:23Z`); signed archives, SBOM and image published |
| E4 per-architecture image scan | **PASS** | final digest `sha256:7521...` scanned for `linux/amd64`, `linux/arm64` and `linux/arm/v7`; no fixed HIGH/CRITICAL finding. The first H10 attempt failed on `libzstd1` CVE-2026-124851 (see the [release incident](#release-incident-the-first-h10-attempt-was-not-clean)) |
| Image signature, SBOM, attestations and live smoke | **PASS** | keyless cosign signature verified at `release.yml@refs/tags/*`; SPDX SBOM and provenance attestations present; live DNS/health/API-v2/schema-v2 smoke passed in `docker-build-push` |
| `latest` pointer | **MOVED AT PUBLICATION — 2.0.0** | At publication, `latest`, `2.0.0` and the then-current minor tag `2.0` resolved to `sha256:7521...`; `2.0.0` remains there and `1.9.5` remains at `sha256:440e...`. Current `latest`/`2.0` is the 2.0.1 image at `sha256:7302...`; GitHub latest release is `v2.0.1` |
| Local structural gate | **GREEN** | `check-file-size.sh` and `check-function-size.sh` pass on `c4833dc`; see [debt register D12](2.1-architecture-debt.md#d12-large-production-files-still-carry-multiple-responsibilities) |
| Final docs/quality gate (2026-12-04) | **PASS** | `check_markdown_links.py` (85 files), `check_config_reference.py --github` (199 keys), `check_migration_guide.py --github` (12 BC IDs), `check_test_matrix.py` (823 names), `check-error-swallowing.sh`, `git diff --check` |

## Historical 2.0.0 tree evidence status (`a9b0928`)

**Historical only — superseded by the hardening wave above.** The `a9b0928`
runtime tree (T0–T17/H4; docs/release tree `5838efc`) was the release candidate
before the audit. Its final-gate evidence remains useful background, but it is
not evidence for `c4833dc`. The intermediate `58d6956`/`2695c5e` candidates and
the older `39ba6da`/`a8ac3a3`/`ec66274` evidence are also historical. H3
(acceptance) and H6 (static version truth) are acceptance/status rows, and B6 is
pre-HA-only delivered evidence, so they are not rerun gates.

| Evidence | Historical status on `a9b0928` | Record |
|---|---|---|
| CI full (all-features/default/no-HA, fmt, clippy, deny, docs) | **HISTORICAL — `5838efc`** | [run 46269898964](https://github.com/kubaeror/sito-dns/actions/runs/46269898964) on `5838efc`: SUCCESS, all jobs green; local full gate on runtime `a9b0928` also green (134 suites, 5,499 passed / 0 failed / 12 ignored). Superseded by the hardening wave |
| H1 24-hour fuzz | **CANCELLED on `a9b0928`; later green on `c4833dc`** | [run 46267500028](https://github.com/kubaeror/sito-dns/actions/runs/46267500028) on `a9b0928` was cancelled (25 shards cancelled, 1 setup success, 0 failures); no 24-hour evidence exists for that tree. The final [run 46508137849](https://github.com/kubaeror/sito-dns/actions/runs/46508137849) is green on `c4833dc` |
| H2 live soak | **SUPERSEDED on `a9b0928`; WAIVED on `c4833dc`** | historical Coolify runtime `a9b0928`, container `2ba128ae142d...`, deployment `aanqyqmh2m0gdveeraiod1xs`, start `2026-11-29T13:51:15Z`; not passed. The final attempted run was invalidated by host power-offs and waived by the release owner on 2026-12-03; no continuous soak claim |
| H4 security review update | **HISTORICAL at `a9b0928`** | review of the pre-hardening tree: no Critical; one Important (predictable HA backup temp) fixed in `78fc832`; R-1 DNAME the only accepted P1. The final H4 delta is **PASS WITH RESIDUALS** on `c4833dc` |
| H7 upgrade E2E, H8 Docker E2E, installer and archived installer E2E, root-gated HA E2E | **HISTORICAL — `a9b0928`; re-run green on `c4833dc`** | installer, 1.9.5 migration/rollback, archived installer, Docker upgrade/rollback and the local root-gated HA lane passed on the pre-hardening tree and were re-run green on the final runtime |
| Thresholded benchmark | **HISTORICAL — `a9b0928`; final run green on `c4833dc`** | [run 46267502096](https://github.com/kubaeror/sito-dns/actions/runs/46267502096) on `a9b0928`: SUCCESS, 34 measured, 50% tolerance, attempt 1, `all benchmarks are within tolerance`. The final [run 46508132385](https://github.com/kubaeror/sito-dns/actions/runs/46508132385) is green on `c4833dc` |
| H3 DNAME acceptance | **GREEN — accepted fail-closed** | P1-1 accepted; `test_dname_unknown_rdata_fails_closed` present; owner DNSSEC maintainer, re-review by 2027-01-31 or a hickory upgrade. This is a separate residual, not a hardening gate |
| B6 1M-row/90-day capacity (R-19) | **DELIVERED at `84eb87a` (historical)** | 4 gated tests passed on the integrated pre-hardening tree before the HA-only T10b/T11 merges; exact samples in [Capacity evidence](#capacity-evidence-b6). The scale tests are unaffected by the hardening diff but remain gated evidence |
| H6 version bump | **GREEN — `2.0.0`** | workspace/OpenAPI report `2.0.0` (historical bump `a8ac3a3`); the OpenAPI snapshot test passed in CI run 46269898964 on `5838efc` |

The tag-time rows from earlier drafts (H10, E4, E5, image
signature/SBOM/attestation/live smoke and the `latest` move) are no longer
pending; they are recorded as delivered in
[Published 2.0.0 release](#published-200-release-2026-12-04).

H1, final CI/E2E, the benchmark and the H4 delta are recorded on `c4833dc`.
H2 remains **waived, not green**. H10, the hosted E4/E5 runs, image
publication/signature and the `latest` move are complete and recorded above;
the release is public, so no further tag or consent step is outstanding for
2.0.0.

## Release gate order

The workflow is a dependency chain, not a set of parallel publications. A
failure in any job stops every job that depends on it, so no later artifact is
published.

| Job | What it proves | Depends on |
| --- | --- | --- |
| `verify-tag` | The tag matches the workspace version in `Cargo.toml` (`vX.Y.Z`) or is a prerelease of that version (`vX.Y.Z-<suffix>`). | — |
| `release-gate` | The tagged commit is an ancestor of the required branch (`release/1.9.x` for 1.9.x, `main` for 2.0) and has a successful `ci-gate` check and `cargo-deny` security check. | `verify-tag` |
| `build-binaries` | All three release archives build (x86_64, aarch64, armv7) and `contrib/install.sh` passes shellcheck. | `verify-tag`, `release-gate` |
| `sbom-and-release` | `SHA256SUMS`, the SPDX SBOM, and cosign keyless signatures are generated and staged as a draft GitHub release. | `verify-tag`, `release-gate`, `build-binaries` |
| `artifact-e2e` | The staged draft is downloadable (it needs a write-capable token); checksums, the cosign identity (`release.yml@refs/tags/*`), `sito --version`, and `sito check-config` all pass. | `sbom-and-release` |
| `docker-build-push` | The multi-arch image is pushed; its digest, platform list, tags, provenance, and SBOM are verified; the digest is scanned by a digest-pinned Trivy (fixed HIGH/CRITICAL gate; unfixed findings are ignored) and signed/verified with cosign keyless signing. The attested digest is also started with a self-contained config: a local rewrite must answer and the image healthcheck must turn `healthy`. | `verify-tag`, `release-gate`, `build-binaries`, `sbom-and-release`, `artifact-e2e` |
| `publish-release` | The staged draft is flipped to published and verified not to be a draft; stable tags are marked latest and prereleases stay prereleases. | `sbom-and-release`, `artifact-e2e`, `docker-build-push` |

The 2.0 gate additionally requires one green root-gated HA ownership run on the
release candidate commit (see
[HA certificate ownership evidence](#ha-certificate-ownership-evidence-root-gated-lane)).
That lane needs `sudo` and uid/gid 65532, so it is a separate manual/weekly
workflow rather than a job in the tag-push chain.

Consequences:

- A tag that does not match the workspace version fails in `verify-tag`, before
  a binary, release asset, or image is produced.
- A tag whose commit is not on the required release branch, or whose CI or
  `cargo-deny` check is missing/red, fails in `release-gate` before any artifact
  is built.
- A failed download, checksum, or artifact E2E check stops the workflow before
  the image is built; the staged release remains a draft. A failed signature or
  SBOM generation fails earlier in `sbom-and-release`, before the draft is
  created.
- A HIGH/CRITICAL image vulnerability or a missing image signature fails
  `docker-build-push`, and the staged release remains a draft.
- `docker-build-push` and `publish-release` are blocking. Neither is optional
  and neither has `continue-on-error`.

The container image is built from the already-built release binaries through
`Dockerfile.release` (`binaries=./prebuilt`); no Rust compilation happens in the
image pipeline. Artifact E2E executes all three architectures in the pinned
`debian:13.8-slim` runtime with QEMU for arm64 and armv7.

### Release-gate check lookup

`release-gate` runs
[`scripts/verify-release-gate.sh`](../scripts/verify-release-gate.sh) on the
tagged commit. It requires exactly two green checks, `ci-gate` and
`cargo-deny`, and ignores the release workflow's own in-progress jobs. Newer
GitHub CLI releases are queried with `gh api --paginate --slurp`; when the
installed `gh` does not know `--slurp`, the script retries once with plain
`--paginate`. Any other error (authentication, network, API) is fatal and is
never retried or hidden. Both pagination shapes are pinned by
`bash scripts/test-verify-release-gate.sh`, and the release evidence is the
green `release-gate` job plus its
`release checks are green for <sha>: ci-gate, cargo-deny` log line.

## 2.0 release gate checklist

The `v2.0.0` release completed every row below; the delivered evidence is in
[Published 2.0.0 release](#published-200-release-2026-12-04) and the evidence
tables above. The table remains the gate definition for the next stable
release. Complete every pre-tag row before creating the next tag. Rows 1 and 2
are tag-push checks that can be pre-checked manually (tag/version and
branch/check ancestry). Rows 9, 10 and 14 are produced only by the tagged
release run, so they are verified after the tag push instead. "Stage" is the
first release candidate at which the gate must be green; evidence from an
earlier candidate carries forward only when the release manager records that no
release-relevant change landed since. A red or missing pre-tag row blocks
tagging; a red tag-push row leaves the release as a draft and blocks
publication.

| # | Gate | Workflow / command | Required evidence | Pass condition | Stage (owner) |
| --- | --- | --- | --- | --- | --- |
| 1 | Tag matches the workspace version | `release.yml` → `verify-tag` | run URL, tag, `Cargo.toml` version | tag is `vX.Y.Z` or a prerelease of the workspace `X.Y.Z` | final (release manager) |
| 2 | Release branch and checks | `release.yml` → `release-gate` (`scripts/verify-release-gate.sh`) | run URL, tagged SHA, `release checks are green for <sha>: ci-gate, cargo-deny` | tagged commit is an ancestor of `main`; `ci-gate` and `cargo-deny` are completed and successful; no failing legacy status | final (release manager) |
| 3 | All-features and default test suites | `ci.yml` → `test` (`cargo test --workspace --all-features --locked`), `ha-matrix`; plus `cargo test --workspace --locked` on the candidate | green `ci-gate` run URL and the default-suite transcript | both suites green and the no-HA/HA matrix green | final (CI owner) |
| 4 | Dependency policy after W0-DEPS | `security.yml` → `cargo-deny` (`deny.toml`) | check-run URL and `cargo deny check` summary | advisories, bans, licenses and sources pass with no unreviewed suppression | final (security reviewer) |
| 5 | Docs truth | `docs.yml` → `meta` (`python3 scripts/check_test_matrix.py`) | run URL and command output | config reference, migration IDs, links and P0/P1 test-matrix names resolve; no stale 2.0 claim | final (docs owner) |
| 6 | Installer E2E | `ci.yml` → `contrib` → `bash contrib/tests/test-installer.sh` | green `contrib` job log | fresh install, live upgrade, backup order and failed-health rollback pass | final if S5 changed (ops owner) |
| 7 | 1.9.5 → 2.0 migration and rollback | `bash scripts/test-migration-1.9.5.sh` | transcript ending `PASS: 1.9.5 data-dir migration and rollback acceptance` | v1.9.5 data dir migrates, v2 answers, users/TOTP/stats DB stay intact, rollback answers | final if S2/S5 changed (ops owner) |
| 7b | Archived installer E2E (E2) | `SITO_ARCHIVE_E2E=1 bash scripts/test-installer-archive-1.9.5.sh` (manual/weekly `archive-installer-e2e.yml`) | transcript ending `PASS: real archived 1.9.5 installer upgrade, migration and rollback` | the real v1.9.5 archive installs with its packaged installer, checksum/signature verification passes, the current installer runs `db migrate` with a 0600 backup, health/DNS/users/stats rows survive, and both the operator rollback and the failed-health pairing rollback restore 1.9.5 with v1 config | final if S2/S5 changed (ops owner) |
| 8 | Docker upgrade E2E | `bash scripts/test-docker-upgrade.sh` | transcript ending `docker upgrade E2E OK (...)` | 1.9.5 container upgrades to the candidate with healthy DNS + healthcheck, then the rollback serves again | final if S2/S5 changed (ops owner) |
| 9 | Per-architecture image scan (E4) | `release.yml` → `docker-build-push` → `Scan the published image for vulnerabilities` | run URL, digest, one `Scanning ...` and one `No HIGH/CRITICAL unfixed vulnerabilities on ...` line per platform | all three platforms are scanned from the published digest and no fixed HIGH/CRITICAL finding remains | final image (security reviewer) |
| 10 | Image signature and attestations | `docker-build-push` cosign steps; [verify the published image](#verify-the-published-image) | digest, `cosign verify` output, provenance, SPDX SBOM, tag map | signature identity `release.yml@refs/tags/*`, provenance and SBOM present, tags point at the digest | final image (release manager) |
| 11 | Root-gated HA ownership (E5) | `ha-ownership.yml` | run URL, SHA, non-root uid, `running 1 test`, `test result: ok. 1 passed` | the m8 ownership test runs under root and passes exactly once | final if HA changed (HA owner) |
| 12 | 24-hour fuzz | `fuzz.yml` with `fuzz_seconds=17280` and `shards=5` | run URL, SHA, five targets, per-target corpus size, empty `fuzz/artifacts/` | no crash, timeout or OOM | final (ops owner) |
| 13 | Thresholded benchmark | `bench.yml` | run URL, baseline environment `github-ubuntu-24.04`, tolerance | no `REGRESSION` line above the tolerance | final (performance owner) |
| 14 | Live image smoke: DNS, health, API v2 and schema v2 | `docker-build-push` → `Smoke-test the published image` | log lines `release image answered smoke.test; healthcheck: healthy` and `release image API smoke: /api/v2/status=<200 or 401> (real auth response); /api/v1/status=404 (removed); fresh stats schema v2; healthcheck: healthy` | the attested digest answers a local rewrite, the image healthcheck turns healthy, API v2 is mounted (200/401, never 404), API v1 is 404, and the fresh data dir is schema v2 | final image (release manager) |
| 15 | Security review | `docs/phase3-security-review.md`, `docs/security-audit.md` | review signed off against the final tree with the open P0/P1 list | no open P0; every open P1 accepted with an owner and review date | final (security reviewer) |
| 16 | `latest` and GitHub latest release point at the new stable tag | commands in [`latest` moved to 2.0.0](#latest-moved-to-200-with-the-final-tag) | `latest` image digest and GitHub latest release tag | `latest` equals the new stable image digest; `gh release list` prints the new stable tag; the previous stable tag remains published | final (release manager) |
| 17 | Catalog release-bound integrity (F2e) | `python3 scripts/generate-catalog.py --check`; focused `sito-clients`/`sito-api` catalog tests; CI `test` job step | `catalog check passed`, green focused tests, green `Verify the embedded catalog and pin are current` step | the committed catalog matches `CATALOG_SHA256`, canonical bytes are current, and the loader has no network path | final (catalog owner) |

The E4 per-architecture scan, E5 root HA lane and E6 release-gate fallback are
linked to their own policy tests and lanes above; this page records their
release evidence rather than redefining their internals.

### Historical pre-tag gate evidence (pre-deferred tree, 2026-11-27/28)

**Historical only.** The results in this table were recorded on
`39ba6da`/`a8ac3a3`/`ec66274`, before T0–T13/T16/T11 changed the tree. They are
not evidence for the current feature tree. The final re-runs of gates 3–8,
11–13, 15 and 17 on `a9b0928` (docs `5838efc`) are recorded in the next
subsection. Rows 1, 2, 9, 10 and 14 are tag-push checks produced only by the
tagged run; their final results are in the published release record above.

| # | Gate | Recorded evidence (historical) |
|---|------|-------------------|
| 3 | All-features and default test suites | Historical frozen gate at `ec66274`: all-features 65 suites **2,469 passed / 0 failed / 5 ignored**, default **2,229 / 0 / 5**, no-HA `sito-api` **371 passed**. Runtime code `39ba6da`; version bump `a8ac3a3`; later `119e98b` is benchmark policy only. |
| 4 | Dependency policy | Historical `cargo deny check` clean: `advisories ok, bans ok, licenses ok, sources ok`, with only the expected `advisory-not-detected` warning for the two reviewed suppressions. |
| 5 | Docs truth | Historical: link, config-reference, migration, test-matrix and catalog checks plus their self-tests passed on that tree; final re-run is green in the table above. |
| 6 | Installer E2E | `bash contrib/tests/test-installer.sh` PASS (`installer E2E OK`). |
| 7 | 1.9.5 → 2.0 migration and rollback | `scripts/test-migration-1.9.5.sh` PASS; transcript reported `sito 2.0.0` and `/api/v2/status version=2.0.0`. The rc.2 → 2.0.0 → rc.2 Docker run also passed. |
| 7b | Archived installer E2E | Real archived 1.9.5 installer run PASS, ending `PASS: real archived 1.9.5 installer upgrade, migration and rollback`. |
| 8 | Docker upgrade E2E | `sito:1.9.5 → sito:2.0.0 → rollback` PASS, including `SITO_NO_MIGRATE` fail-closed and conflicting-switch fail-closed. |
| 11 | Root-gated HA ownership (local) | `sudo bash scripts/test-ha-ownership-root.sh` PASS with exactly `running 1 test` / `test result: ok. 1 passed` for `test_m8_root_owned_key_chown_activates_ha`. The hosted E5 lane later passed on `f1d5c0a` ([run 47248855337](https://github.com/kubaeror/sito-dns/actions/runs/47248855337)). |
| 12 | 24-hour fuzz | [Run 45922217501](https://github.com/kubaeror/sito-dns/actions/runs/45922217501) on `39ba6da`: 25/25 fuzz jobs success, 17,281 s per shard, zero crash artifacts. |
| 13 | Thresholded benchmark | [Run 45998874503](https://github.com/kubaeror/sito-dns/actions/runs/45998874503) on `119e98b`: 34 benchmarks, 50% tolerance, `+100%` noise for one contended benchmark, attempt 1 passed `all benchmarks are within tolerance`; baseline run 45992573047. |
| 15 | Security review | Historical H4 sign-off at `39ba6da` (docs `6ebabbc`): no open P0; only R-1 DNAME accepted P1 with owner and 2027-01-31 review date. The pre-hardening H4 update at `a9b0928` fixed the Important `78fc832`; that verdict is historical and does not cover the hardening diff. |
| 16 | `latest` pointer | At the time of that historical tree `latest` was still `v1.9.5`; the final `v2.0.0` release later moved it to `sha256:7521...`. |
| 17 | Catalog release-bound integrity | `python3 scripts/generate-catalog.py --check` passes; catalog-focused tests and the CI catalog check are green. |

### Historical pre-hardening gate evidence (`5838efc`, runtime `a9b0928`)

**Historical only — superseded by the hardening wave.** The local full gate on
`a9b0928` and CI on the docs/release tree `5838efc` were green for the
pre-hardening tree. The code changed in Tasks 1–18, so these results are not
evidence for `c4833dc`.

| # | Gate | Command / run | Result on the historical pre-hardening tree |
|---|------|---------------|--------------------------|
| 2 | Release branch and checks | [CI run 46269898964](https://github.com/kubaeror/sito-dns/actions/runs/46269898964) on `5838efc` | **SUCCESS**, all jobs green |
| 3 | All-features and default test suites | local: fmt, size, clippy `-D warnings`, `cargo test --workspace --all-features --locked`, default `cargo test --workspace --locked`, no-HA `sito-api`; plus CI run above | all green: **134 suites, 5,499 passed / 0 failed / 12 ignored** |
| 4 | Dependency policy | `cargo deny check` | green (`advisories`, `bans`, `licenses`, `sources` ok, only the reviewed advisory-suppression warning) |
| 5 | Docs truth | docs lane in CI run 46269898964; local link/config/migration/test-matrix/catalog checks | green |
| 6 | Installer E2E | `bash contrib/tests/test-installer.sh` | PASS — `installer E2E OK` |
| 7 | 1.9.5 → 2.0 migration and rollback | `SITO_OLD_BIN=/tmp/opencode/sito-1.9.5/target/debug/sito SITO_NEW_BIN=$PWD/target/debug/sito bash scripts/test-migration-1.9.5.sh` | PASS — `PASS: 1.9.5 data-dir migration and rollback acceptance` |
| 7b | Archived installer E2E | `SITO_NEW_BIN=$PWD/target/debug/sito SITO_ARCHIVE_E2E=1 bash scripts/test-installer-archive-1.9.5.sh` | PASS — `PASS: real archived 1.9.5 installer upgrade, migration and rollback` |
| 8 | Docker upgrade E2E | `bash scripts/test-docker-upgrade.sh` | PASS — `docker upgrade E2E OK (sito:1.9.5 -> sito:phase3 -> rollback)`, including no-config-migrate fail-closed, DB-only migrate, conflicting-switch fail-closed, auto config+DB migration and rollback |
| 11 | Root-gated HA ownership (local) | `sudo -E env PATH=... CARGO_HOME=... RUSTUP_HOME=... bash scripts/test-ha-ownership-root.sh` | PASS — exactly `running 1 test` / `test result: ok. 1 passed` (`test_m8_root_owned_key_chown_activates_ha`); the later hosted E5 run 47248855337 passed on `f1d5c0a` |
| 12 | 24-hour fuzz | [run 46267500028](https://github.com/kubaeror/sito-dns/actions/runs/46267500028) on `a9b0928` | **CANCELLED** — 25 shards cancelled; not 24-hour evidence for this tree. The final H1 [run 46508137849](https://github.com/kubaeror/sito-dns/actions/runs/46508137849) is green on `c4833dc` |
| 13 | Thresholded benchmark | [run 46267502096](https://github.com/kubaeror/sito-dns/actions/runs/46267502096) on `a9b0928` | **HISTORICAL SUCCESS** — 34 measured, 50% tolerance, attempt 1, `all benchmarks are within tolerance`, one documented `+100%` noise entry. The final [run 46508132385](https://github.com/kubaeror/sito-dns/actions/runs/46508132385) is green on `c4833dc` |
| 15 | Security review | pre-hardening H4 review on `a9b0928`; whole-branch review | historical: no Critical; one Important (predictable HA backup temp) fixed in `78fc832`; R-1 DNAME the only accepted P1. The final H4 delta is **PASS WITH RESIDUALS** on `c4833dc` |
| 17 | Catalog release-bound integrity | `python3 scripts/generate-catalog.py --check`; CI run above | green |

### Catalog release-bound integrity (F2e)

The catalog is refreshable only by a new release. Run these on the release
candidate (and confirm the CI `test` job ran the same check on the tagged SHA):

```bash
python3 scripts/generate-catalog.py --check
cargo test -p sito-clients --all-features catalog
cargo test -p sito-api --all-features catalog
```

Expected evidence:

- `catalog check passed: ... is up to date` from the offline check. It never
  uses the network; the SHA-256 pin and canonical bytes catch any hand edit.
- The focused tests pass, including
  `catalog_module_has_no_network_path` and
  `catalog_attribution_names_embedded_source`. The no-network test is a
  source/manifest tripwire, not a formal proof.
- The green CI step `Verify the embedded catalog and pin are current` in the
  `test` job.
- If the release intentionally refreshed metadata, the same PR records the
  `catalog.json` diff, the new `CATALOG_SHA256`, the license/attribution review
  and the `catalog_version` decision from the
  [catalog refresh runbook](catalog.md#release-time-refresh-runbook). List
  bodies must still be runtime downloads; no catalog fetch or
  `sito catalog update` command may appear.

## Tag and publication rules

| Tag | GitHub release | Docker tags |
| --- | --- | --- |
| `vX.Y.Z` (matches the workspace version) | Staged as a draft, then published and marked latest after the image passes | `X.Y.Z`, `X.Y`, `latest` |
| `vX.Y.Z-<suffix>` (same base version) | Staged as a draft, then published as a prerelease (never latest) after the image passes | `X.Y.Z-<suffix>` only |
| Anything else | Workflow fails in `verify-tag` | Nothing is pushed |

The prerelease decision is `contains(github.ref_name, '-')`. A prerelease tag
therefore cannot publish or move `latest` or the moving `<major>.<minor>` tag,
and cannot mark the GitHub release as a stable/latest release.

### `latest` moved to 2.0.0 with the final tag

**Historical record.** This subsection records the 2.0.0 publication. The
current `latest` and `2.0` tags point at the 2.0.1 digest `sha256:7302...`; see
[Published 2.0.1 patch release](#published-201-patch-release-2026-12-04) for the
current pointers.

Prerelease tags such as `v2.0.0-rc.2` may publish version-only Docker tags and a
prerelease GitHub release, but they must not move the repository's `latest`
image tag or latest release pointer. The rc.2 prerelease correctly left `latest`
on the then-current 1.9.5; the final `v2.0.0` release moved `latest` and `2.0`
at publication. The historical post-2.0.0 state was recorded with:

```bash
IMAGE="ghcr.io/kubaeror/sito-dns"
LATEST_DIGEST="$(docker buildx imagetools inspect "${IMAGE}:latest" \
  --format '{{.Manifest.Digest}}')"
V2_DIGEST="$(docker buildx imagetools inspect "${IMAGE}:2.0.0" \
  --format '{{.Manifest.Digest}}')"
V20_DIGEST="$(docker buildx imagetools inspect "${IMAGE}:2.0" \
  --format '{{.Manifest.Digest}}')"
V195_DIGEST="$(docker buildx imagetools inspect "${IMAGE}:1.9.5" \
  --format '{{.Manifest.Digest}}')"
printf 'latest=%s\n2.0.0=%s\n2.0=%s\n1.9.5=%s\n' \
  "${LATEST_DIGEST}" "${V2_DIGEST}" "${V20_DIGEST}" "${V195_DIGEST}"
gh release list --limit 100 --json tagName,isLatest \
  --jq '.[] | select(.isLatest) | .tagName'
```

Expected at the 2.0.0 publication: `latest`, `2.0.0` and `2.0` all printed
`sha256:7521210792591b7582f3700496a18c73e1c345854f7062f5e28b2e89bad75ccb`,
`1.9.5` printed
`sha256:440e881c2d0bc8c814ad4a0210501bd9e7e361a08a9483326c38ca11cb5bf77e`,
and `gh release list` printed `v2.0.0`.

Current post-2.0.1 state: `latest`, `2.0.1` and `2.0` all print
`sha256:7302d60e5530c0f5d72b1aade7ffe13e45eafe1e573a4c75b924f6f35fb3f9af`,
`2.0.0` prints
`sha256:7521210792591b7582f3700496a18c73e1c345854f7062f5e28b2e89bad75ccb`,
`1.9.5` prints
`sha256:440e881c2d0bc8c814ad4a0210501bd9e7e361a08a9483326c38ca11cb5bf77e`,
and `gh release list` prints `v2.0.1`. A prerelease that moved either pointer is
a release blocker and must be reverted before proceeding (see the prerelease
checks in [Verify the published image](#verify-the-published-image)).

## Verify the workflow run

**Status 2026-12-04: H10 completed for 2.0.0; the current H10 is 2.0.1.** The
`v2.0.0` tag was pushed and the
[run 47247375431](https://github.com/kubaeror/sito-dns/actions/runs/47247375431)
is SUCCESS on `f1d5c0a`; that release became public at publication. The current
2.0.1 H10 [run
47318101852](https://github.com/kubaeror/sito-dns/actions/runs/47318101852)
also succeeded (see
[Published 2.0.1 patch release](#published-201-patch-release-2026-12-04)). The
commands below remain the procedure for the next release.

After pushing a release tag:

```bash
gh run list --workflow release.yml --limit 5
gh run watch <run-id> --exit-status
```

Expected: `verify-tag`, all three `build-binaries` matrix jobs,
`sbom-and-release`, `artifact-e2e`, `docker-build-push`, and `publish-release`
are green. The `docker-build-push` log ends with
`Verified ghcr.io/<owner>/<repo>@sha256:...`, the platform list, and the
generated tags. The release is a draft until `publish-release` succeeds.

## Verify the published image

Set the release tag and derive the Docker tag, which omits the leading `v`. The
default below is the current 2.0.1 release; for the historical 2.0.0 image, set
`RELEASE_TAG=v2.0.0` explicitly:

```bash
RELEASE_TAG=v2.0.1
IMAGE="ghcr.io/kubaeror/sito-dns"
TAG="${RELEASE_TAG#v}"
```

### 1. Digest exists and is well formed

```bash
DIGEST="$(docker buildx imagetools inspect "${IMAGE}:${TAG}" \
  --format '{{.Manifest.Digest}}')"
printf '%s\n' "${DIGEST}"
```

Expected: `sha256:` followed by 64 lowercase hex characters, and the same value
reported by `docker-build-push` in the workflow log.

### 2. All release platforms are present

```bash
docker buildx imagetools inspect "${IMAGE}:${TAG}" \
  --format '{{range .Manifest.Manifests}}{{.Platform.OS}}/{{.Platform.Architecture}}{{with .Platform.Variant}}/{{.}}{{end}} {{end}}'
```

Expected: includes `linux/amd64`, `linux/arm64` (or the equivalent OCI/BuildKit
spelling `linux/arm64/v8`), and `linux/arm/v7`. Attestation manifests also
appear as `unknown/unknown`; they are expected and are not release platforms.
The release job runs the same allowlist through
`scripts/check-release-platforms.sh`, normalizing `linux/arm64/v8` to
`linux/arm64`; the other two platforms are still mandatory.

### 3. Provenance attestation is present

```bash
docker buildx imagetools inspect "${IMAGE}@${DIGEST}" \
  --format '{{json .Provenance}}' | grep -q '"SLSA"'
echo "provenance: $?"
```

Expected: exit status `0` and `provenance: 0`. An empty object, `null`, or a
missing key means the build did not attach provenance and the release job
should have failed.

### 4. SPDX SBOM attestation is present

```bash
docker buildx imagetools inspect "${IMAGE}@${DIGEST}" \
  --format '{{json .SBOM}}' | grep -q '"SPDX"'
echo "sbom: $?"
```

Expected: exit status `0` and `sbom: 0`.

### 5. Tags point at the same digest

```bash
check_digest() {
  local ref="$1" got
  got="$(docker buildx imagetools inspect "${ref}" --format '{{.Manifest.Digest}}')"
  printf '%s -> %s\n' "${ref}" "${got}"
  [ "${got}" = "${DIGEST}" ]
}

if [ "${RELEASE_TAG}" = "${RELEASE_TAG%-*}" ]; then
  # Stable tag: version, moving major.minor, and latest all move together.
  check_digest "${IMAGE}:${TAG}"
  check_digest "${IMAGE}:${TAG%.*}"
  check_digest "${IMAGE}:latest"
else
  # Prerelease: only the full version tag was published.
  check_digest "${IMAGE}:${TAG}"
fi
```

Expected for a stable tag: all three lines print `${DIGEST}`. Expected for a
prerelease tag: only one line, and it prints `${DIGEST}`.

Confirm that a prerelease did not move `latest` (a missing `latest` tag also
passes, because nothing was moved):

```bash
if [ "${RELEASE_TAG}" = "${RELEASE_TAG%-*}" ]; then
  # Stable: latest must be this digest.
  latest="$(docker buildx imagetools inspect "${IMAGE}:latest" \
    --format '{{.Manifest.Digest}}')"
  [ "${latest}" = "${DIGEST}" ]
  echo "latest rule: $?"
else
  # Prerelease: latest must not be this digest (or must not exist yet).
  if docker buildx imagetools inspect "${IMAGE}:latest" \
      --format '{{.Manifest.Digest}}' 2>/dev/null | grep -Fxq "${DIGEST}"; then
    echo "latest rule: 1 (latest incorrectly points at the prerelease)"
  else
    echo "latest rule: 0"
  fi
fi
```

Expected: `latest rule: 0`.

### 6. GitHub release state

`isPrerelease` is available from `gh release view`, but `isLatest` is not; the
latest-release pointer must be read from `gh release list`.

```bash
gh release view "${RELEASE_TAG}" --json tagName,isPrerelease
gh release list --limit 100 --json tagName,isLatest \
  --jq '.[] | select(.isLatest) | .tagName'
```

Expected for a stable tag: `gh release view` prints
`{"isPrerelease":false,"tagName":"vX.Y.Z"}` and the `gh release list` command
prints the same tag (`vX.Y.Z`). Expected for a prerelease tag: `gh release view`
prints `{"isPrerelease":true,"tagName":"vX.Y.Z-<suffix>"}` and `gh release list`
prints the previous stable tag (for example `vX.Y.<Z-1>`), never the prerelease
tag. If no release is marked latest, the list command prints nothing.

## Verify the signed release assets

The `artifact-e2e` job performs these checks automatically. To reproduce them
for the x86_64 archive:

```bash
mkdir -p /tmp/sito-verify && cd /tmp/sito-verify
gh release download "${RELEASE_TAG}" \
  --pattern "sito-${RELEASE_TAG}-x86_64-unknown-linux-gnu.tar.gz*" \
  --pattern 'SHA256SUMS'

archive="sito-${RELEASE_TAG}-x86_64-unknown-linux-gnu.tar.gz"
sha256sum -c "${archive}.sha256"
grep -F "  ${archive}" SHA256SUMS | sha256sum -c -

cosign verify-blob \
  --certificate "${archive}.pem" \
  --signature "${archive}.sig" \
  --certificate-identity-regexp \
    '^https://github.com/kubaeror/sito-dns/\.github/workflows/release\.yml@refs/tags/.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "${archive}"

tar -xzf "${archive}"
"./sito-${RELEASE_TAG}-x86_64-unknown-linux-gnu/sito" --version
"./sito-${RELEASE_TAG}-x86_64-unknown-linux-gnu/sito" check-config \
  --config "./sito-${RELEASE_TAG}-x86_64-unknown-linux-gnu/config.example.toml"
```

Expected: both checksum checks print `OK`, `cosign verify-blob` prints
`Verified OK`, and `--version` prints the version matching the tag.

## Per-architecture image scan (E4)

The `docker-build-push` job scans the published digest once for each promised
platform (`linux/amd64`, `linux/arm64`, `linux/arm/v7`) with the digest-pinned
Trivy image and fails on a fixed HIGH/CRITICAL finding. The scan's shape and
platform coverage are owned by E4 and pinned by
`bash scripts/test-release-workflow.sh`; this checklist records the evidence
from the `Scan the published image for vulnerabilities` step.

Record for a tag run:

- the run URL and the image digest;
- one `Scanning ghcr.io/<owner>/<repo>@sha256:... for linux/<platform>` line
  for each of `linux/amd64`, `linux/arm64` and `linux/arm/v7`;
- the matching `No HIGH/CRITICAL unfixed vulnerabilities on linux/...` line for
  each platform;
- the `Verified ghcr.io/<owner>/<repo>@sha256:...` line from the preceding
  verification step.

Pass condition: the job is green and every `Scanning` and `No HIGH/CRITICAL`
line names the same digest as the verified, signed image. A fixed finding on
any single platform fails the release. Unfixed findings are intentionally
ignored, as documented in the workflow.

**Final recorded result (`f1d5c0a`, 2026-12-04).** Run 47247375431 scanned
`ghcr.io/kubaeror/sito-dns@sha256:7521210792591b7582f3700496a18c73e1c345854f7062f5e28b2e89bad75ccb`
for `linux/amd64`, `linux/arm64` and `linux/arm/v7`; the job passed with no
fixed HIGH/CRITICAL finding. The first H10 attempt failed this gate on
`libzstd1` CVE-2026-124851; see the
[release incident](#release-incident-the-first-h10-attempt-was-not-clean).

## Upgrade, installer and Docker E2E

All four real upgrade paths were re-run green on the final runtime `c4833dc`
(2026-12-03), plus the local root-gated HA lane. The installer and migration
scripts are owned by E1/E2; this checklist records their evidence.

1. Installer E2E, run by the `contrib` job in CI:

   ```bash
   bash contrib/tests/test-installer.sh
   ```

   Expected: a fresh install, a live upgrade over a running binary, the config
   backup after the service stop, capability/`getcap` checks, the
   failed-health rollback, the default stats-DB migration before the new server
   starts, the 1.9.x → 1.9.x skip, the `--no-migrate` skip with forced
   `SITO_DB_AUTO_MIGRATE=0` and fail-closed rollback, partial-migration DB
   restore, pre-2.0 binary/config pairing, the “stop without a backup”
   recovery path, and the runnable v1-config recovery command all pass. Record
   the green `contrib` job URL.

2. Binary migration and rollback, against a real v1.9.5 data directory:

   ```bash
   # Either provide binaries or let the script build both trees.
   SITO_OLD_BIN=/path/to/v1.9.5/sito \
   SITO_NEW_BIN=/path/to/2.0/sito \
     bash scripts/test-migration-1.9.5.sh
   ```

   Expected transcript tail:
   `PASS: 1.9.5 data-dir migration and rollback acceptance`. Record the
   v1.9.5 version line, the migrated `/api/v2/status` version, the read-only
   `stats.db` integrity check, and the rollback rewrite answer.

3. Docker upgrade and rollback, with the previous image and candidate image
   available locally:

   ```bash
   docker build -t sito:1.9.5 <v1.9.5-worktree>
   docker build -t sito:phase3 .
   OLD_IMAGE=sito:1.9.5 NEW_IMAGE=sito:phase3 \
     bash scripts/test-docker-upgrade.sh
   ```

   Expected transcript tail:
   `docker upgrade E2E OK (sito:1.9.5 -> sito:phase3 -> rollback)`, after the
   candidate answered DNS and reported `healthy`, the `SITO_NO_MIGRATE=1` run
   stayed fail-closed without a backup, the default candidate start wrote a
   0600 `stats.db.v1.bak`, and the rollback container answered again with the
   v1 data.

4. Real archived installer, not a fabricated 1.9.5 binary. This lane needs
   network access and is therefore manual/weekly, never default PR CI:

   ```bash
   SITO_ARCHIVE_E2E=1 \
   SITO_NEW_BIN="$PWD/target/debug/sito" \
   SITO_ARCHIVE_KEEP_TMP=1 \
     bash scripts/test-installer-archive-1.9.5.sh
   ```

   Without `SITO_ARCHIVE_E2E=1` the script exits before any download. It pins
   `SITO_ARCHIVE_TAG=v1.9.5`, downloads the published archive and
   `SHA256SUMS`, always verifies the SHA-256, then installs a pinned
   checksum-verified cosign **before** extracting the archive and verifies the
   archive signature with the certificate identity
   `https://github.com/kubaeror/sito-dns/.github/workflows/release.yml@refs/tags/v1.9.5`.
   No archive content is executed before that verification.
   `SITO_ARCHIVE_ALLOW_UNSIGNED=1` is the only skip; it prints `SKIP`, still
   verifies SHA-256, and never claims a signature was verified. The script
   installs the real archive with its own packaged `install.sh` into a temp
   prefix behind a fake systemctl wrapper, seeds a v1 data directory through
   the real 1.9.5 server, migrates the config with the current binary
   (`config migrate --from v1 --to v2 --backup`, the documented
   precondition), then runs the current installer with the local 2.x binary.

   Expected transcript tail:
   `PASS: real archived 1.9.5 installer upgrade, migration and rollback`.
   Record the archived 1.9.5 `--version` line, the SHA-256 `OK` line, the
   independent cosign checksum/`Verified OK` output, the `Migrating stats
   database` and 0600 `stats.db.v1.bak` lines, the exact preserved query_log
   count, the `/api/v2/status` version, the rollback `live pid … is 'sito
   1.9.5'` and `/api/v2/status is absent (HTTP 404)` lines, and the
   `Restoring matching v1 configuration` line from the failed-health rollback.
   The same lane is available as the manual/weekly
   [`archive-installer-e2e.yml`](../.github/workflows/archive-installer-e2e.yml)
   workflow. The offline wiring/policy check is
   `bash scripts/test-installer-archive-e2e.sh` and runs in the `contrib` CI
   job; it does not download anything.

A failed or missing transcript blocks the release. Record the command, commit
SHA, date and transcript path for all four runs.

**Final recorded results (`c4833dc`, 2026-12-03).** All four lanes and the root
HA lane passed on the final runtime:

- Installer E2E: `bash contrib/tests/test-installer.sh` → `installer E2E OK`.
- H7 binary migration and rollback (after recreating the v1.9.5 worktree):
  `SITO_OLD_BIN=... SITO_NEW_BIN=$PWD/target/debug/sito bash scripts/test-migration-1.9.5.sh`
  → `PASS: 1.9.5 data-dir migration and rollback acceptance` (log
  `/tmp/migration-c4833dc.log`).
- Archived installer E2E:
  `SITO_NEW_BIN=$PWD/target/debug/sito SITO_ARCHIVE_E2E=1 bash scripts/test-installer-archive-1.9.5.sh`
  → `PASS: real archived 1.9.5 installer upgrade, migration and rollback`.
- H8 Docker upgrade E2E: `bash scripts/test-docker-upgrade.sh` →
  `docker upgrade E2E OK (sito:1.9.5 -> sito:phase3 -> rollback)`.
- Root-gated HA ownership: `1 passed; 0 failed` for
  `test_m8_root_owned_key_chown_activates_ha`.
- Batch log `/tmp/final-e2e-c4833dc.log`; the batch's first migration attempt
  failed only because `/tmp/opencode/sito-1.9.5` had been pruned, and the rerun
  above passed.

**Historical recorded results (`a9b0928`, docs `5838efc`; superseded by the hardening wave).** All four lanes passed on that pre-hardening tree:

- Installer E2E: `bash contrib/tests/test-installer.sh` → `installer E2E OK`.
- H7 binary migration and rollback:
  `SITO_OLD_BIN=/tmp/opencode/sito-1.9.5/target/debug/sito SITO_NEW_BIN=$PWD/target/debug/sito bash scripts/test-migration-1.9.5.sh`
  → `PASS: 1.9.5 data-dir migration and rollback acceptance`.
- Archived installer E2E:
  `SITO_NEW_BIN=$PWD/target/debug/sito SITO_ARCHIVE_E2E=1 bash scripts/test-installer-archive-1.9.5.sh`
  → `PASS: real archived 1.9.5 installer upgrade, migration and rollback`.
- H8 Docker upgrade E2E: `bash scripts/test-docker-upgrade.sh` →
  `docker upgrade E2E OK (sito:1.9.5 -> sito:phase3 -> rollback)`, including
  no-config-migrate fail-closed, DB-only migrate, conflicting-switch
  fail-closed, auto config+DB migration and rollback.

**Historical recorded results (pre-deferred tree, 2026-11-27/28).** All four
lanes were green on that earlier candidate; the final results above supersede
them for the 2.0.0 release.

- Installer E2E: `bash contrib/tests/test-installer.sh` → `installer E2E OK`.
- H7 binary migration and rollback: `scripts/test-migration-1.9.5.sh` → PASS;
  the transcript reported `sito 2.0.0` and `/api/v2/status version=2.0.0` with
  the v1 user/TOTP/stats data intact. The rc.2 → 2.0.0 → rc.2 Docker run also
  passed (v2 config/schema, 2.0.0 no-op DB check, rollback answers).
- H8 Docker upgrade E2E: `sito:1.9.5 → sito:2.0.0 → rollback` → PASS, including
  `SITO_NO_MIGRATE` fail-closed without a backup and the conflicting-switch
  fail-closed rejection.
- Archived installer E2E: real archived 1.9.5 run → PASS, ending
  `PASS: real archived 1.9.5 installer upgrade, migration and rollback`
  (failed-health rollback plus exact v1 config/DB pairing).

## Live DNS, health, API and schema smoke (E8)

The `Smoke-test the published image` step in `docker-build-push` starts the
exact attested digest (`${IMAGE}@${DIGEST}`, never a tag or a rebuild) with a
self-contained config, queries `smoke.test`, and waits for the image
healthcheck. It is the release-time live DNS/health gate; the `container.yml`
compose smoke remains the pull-request mechanism and does not replace it.

A second container from the same digest enables the admin web UI
(`[web] enabled = true`, host port 18080, probed at `127.0.0.1:18080`) with a
fresh data dir and a real admin account created by `reset-admin`. Both
containers use named
Docker volumes initialised from the image's 65532-owned `/var/lib/sito`
(a runner-owned host bind mount would make the container entrypoint's
post-migration ownership restore fail without `CAP_CHOWN`) and rewrite
`localhost.` locally, so the healthcheck never depends on an upstream answer.
It proves the 2.0 surface:

- `GET /api/v2/status` returns the real authentication response (`401` without
  a token, or `200` if anonymous access is ever allowed) and never `404`.
- `GET /api/v1/status` returns `404`: API v1 is removed with no alias or
  redirect.
- `GET /health` returns `200 {"status":"ok"}` and the image healthcheck turns
  `healthy`. The direct `/health` assertion is what proves the public readiness
  endpoint is served: on a non-HA node `run_healthcheck_or_web` treats an
  unreachable admin listener as non-fatal, so the healthcheck alone does not
  prove `/health`.
- After the server is stopped, a read-only
  `sito db migrate --config /etc/sito/config.toml --dry-run` on the same data
  dir reports `already at schema version 2`, proving a fresh 2.0 install
  creates a schema-v2 stats database without modifying it.

Record the run URL, image digest, and both log lines:

```text
release image answered smoke.test; healthcheck: healthy
release image API smoke: /api/v2/status=401 (real auth response); /api/v1/status=404 (removed); fresh stats schema v2; healthcheck: healthy
```

Pass condition: the step is green, neither container exited early, the DNS
rewrite answered, both healthchecks are `healthy`, `/api/v2/status` is `200` or
`401`, `/api/v1/status` is `404`, and the dry run reports schema version 2.
Repeat on the final tagged image.

Manual caveat: the smoke needs Docker with the published digest available (the
release runner logs in to GHCR for the push, so the digest pull is local). To
re-run it manually for an existing release without `docker-build-push`:

```bash
IMAGE=ghcr.io/kubaeror/sito-dns
GITHUB_REF_NAME=v2.0.0   # the run step derives `sito 2.0.0` from this
DIGEST="$(docker buildx imagetools inspect "${IMAGE}:v2.0.0" --format '{{json .Manifest.Digest}}' | tr -d '"')"
docker run --rm --entrypoint /usr/bin/sito "${IMAGE}@${DIGEST}" --version
# Then repeat the container/config/curl/db-migrate commands from the workflow
# step; always use "${IMAGE}@${DIGEST}", never the tag.
```

## HA certificate ownership evidence (root-gated lane)

The HA key-ownership handoff is verified by
[`ha-ownership.yml`](../.github/workflows/ha-ownership.yml), which runs
`scripts/test-ha-ownership-root.sh` under `sudo -E` with `PATH`, `CARGO_HOME`,
`RUSTUP_HOME` and `CARGO_TARGET_DIR` preserved. It is a manual/weekly lane, not
a pull-request or `ci-gate` check, because GitHub-hosted runners are non-root
and the test chowns a root-owned 0600 key to uid/gid 65532 and runs a probe as
that identity.

Before publishing a release, run it on the release candidate commit:

```bash
gh workflow run ha-ownership.yml --ref <release-commit-or-branch>
gh run list --workflow ha-ownership.yml --limit 1
gh run watch <run-id> --exit-status
```

Record in the release checklist:

- the run URL and commit SHA;
- the non-root `runner uid:` line printed before `sudo`;
- `running 1 test` and `test result: ok. 1 passed` for
  `test_m8_root_owned_key_chown_activates_ha` (a zero-test or non-root run
  fails the job; it is never a skip);
- confirmation from the test output that uid/gid 65532 could not read the
  root-owned key, that the `chown` succeeded, and that the real mTLS listener,
  `/health` and `/api/v2/ha/status` became ready.

A red or missing run blocks the release. Locally the same check is
`sudo bash scripts/test-ha-ownership-root.sh`; the workflow itself cannot be
executed without a root-capable runner.

**Final hosted E5 result (`f1d5c0a`, 2026-12-04).** [Run
47248855337](https://github.com/kubaeror/sito-dns/actions/runs/47248855337)
succeeded: the `root-ownership` job ran on `f1d5c0a` and completed in 1m54s.

**Final local result (`c4833dc`, 2026-12-03).** `sudo bash
scripts/test-ha-ownership-root.sh` passed with exactly `running 1 test` and
`test result: ok. 1 passed` for `test_m8_root_owned_key_chown_activates_ha`.
The hosted E5 lane was dispatched after the workflow reached `main` and passed
on the release commit; the local lane remains the Gate 11 evidence on the final
runtime.

**Historical local result (2026-11-27).** The same lane passed with exactly
`running 1 test` / `test result: ok. 1 passed` (target
`/tmp/sito-root-target`).

**Historical local result (`a9b0928`, docs `5838efc`; superseded by the hardening wave).** `sudo -E env PATH=...
CARGO_HOME=... RUSTUP_HOME=... bash scripts/test-ha-ownership-root.sh` passed
with exactly `running 1 test` / `test result: ok. 1 passed` for
`test_m8_root_owned_key_chown_activates_ha`. The later hosted E5 run
47248855337 passed on `f1d5c0a`.

## Fuzz evidence (24-hour release checklist)

The nightly `fuzz.yml` smoke is not release evidence. Before publishing a 2.0
release, run the 24-hour checklist on the release candidate commit:

```bash
gh workflow run fuzz.yml \
  --ref <release-commit-or-branch> \
  -f fuzz_seconds=17280 \
  -f shards=5
gh run list --workflow fuzz.yml --limit 1
gh run watch <run-id> --exit-status
```

The workflow runs on GitHub-hosted `ubuntu-24.04` only. GitHub-hosted jobs stop
after 6 hours, so the 24-hour checklist is five parallel 4.8-hour shards per
target (≈24 target-hours aggregate); each job keeps 72 minutes of headroom for
checkout/build/setup/upload. No self-hosted runner is required.

Record in the release checklist:

- run URL and commit SHA;
- all five matrix targets (`dns_wire`, `abp_parser`, `dnssec_response`,
  `ha_bundle`, `config_toml`) completed with no crash, timeout or OOM;
- `fuzz_seconds=17280` × `shards=5` (≈24 target-hours aggregate) and the
  per-input timeout of 10 s;
- the checked-in seed-corpus size before the run and the corpus size reported
  by the job after the run (a growing corpus is expected; a crash is not);
- confirmation that `fuzz/artifacts/` is empty for every target.

A crash or timeout is a release blocker. Save the input and add it as a
`seed-*` file only after the defect is fixed. `fuzz/README.md` documents the
targets, corpus, dictionaries and exact local commands.

**Final H1 result (`c4833dc`, 2026-11-30 → 2026-12-01).** [Run
46508137849](https://github.com/kubaeror/sito-dns/actions/runs/46508137849) is
**SUCCESS**: 1 matrix-prepare job plus **25/25 fuzz shards** (five targets × five
shards), each with `fuzz_seconds=17280` (4 h 48 m). The jobs ran
`2026-11-30T20:37:46Z` → `2026-12-01T01:30–01:33Z`, and the failure-only
artifact API returned `total_count=0` (zero crash artifacts). This closes H1 on
the final runtime.

**Historical H1 run (cancelled).** [Run
46267500028](https://github.com/kubaeror/sito-dns/actions/runs/46267500028) on
`a9b0928` was **cancelled**: 25 shards cancelled, 1 setup success, 0 failures.
There is no 24-hour evidence for that tree.

### Recorded H1 result (2026-11-27 historical)

**Historical only — not evidence for the final tree.** H1 ran on the pre-deferred
`feat/2.0.0` head `39ba6da` as
[run 45922217501](https://github.com/kubaeror/sito-dns/actions/runs/45922217501):
**25/25 fuzz jobs succeeded**, each shard reported
`Done ... in 17281 second(s)`, and every target uploaded **zero crash
artifacts**. Shard-0 corpus and coverage:

| Target | Executions | Corpus | Coverage |
|---|---:|---:|---:|
| `abp_parser` | 81,024,699 | 5,667 inputs / 2,454 KiB | 3,909 |
| `dns_wire` | 334,559,004 | 5,790 inputs / 1,032 KiB | 5,975 |
| `dnssec_response` | 207,931,129 | 6,463 inputs / 1,451 KiB | 7,301 |
| `config_toml` | 172,260,578 | 6,548 inputs / 1,879 KiB | 5,999 |
| `ha_bundle` | 375,042,628 | 9,789 inputs / 3,301 KiB | 7,036 |

## Soak evidence (7-day live soak, H2)

H2 is a live runtime soak, separate from the gated B6 1M-row/90-day database
capacity test. It runs the final runtime on Coolify and probes DNS
rewrite, `/health`, memory/CPU, restarts and error logs every 60 s.

**Status: WAIVED by the release owner on 2026-12-03 — NOT GREEN.** The final
attempted run on `c4833dc` did not produce a continuous soak, and the release
owner explicitly accepted the waiver instead of restarting the clock. This is
weaker evidence than a 3-day soak; do not describe it as passed.

- Run start `2026-11-30T20:56:48Z`, container `af0838b135b2`, image
  `ktvyimoldv1elda5uo7p4p5b:c4833dc...`; healthy with `restarts 0` at start.
- CSV: 2894 rows, first `2026-11-30T20:57:05Z`, last `2026-12-03T21:00:04Z`,
  span **259,379 s = 3.002 days**.
- **Not continuous:** gaps of **38,983 s (~10.8 h)** and **46,912 s (~13 h)**,
  plus 2 bad rows.
- Host `srv-1` powered off at `2026-11-30T21:41Z` and `2026-12-02T23:41Z`
  (`systemd-logind: Power key pressed short`); it booted again at
  `2026-12-03T12:42Z`, and the app/monitor auto-restarted (app start
  `2026-12-03T12:42:51Z`). The failure was host power management, not sito.
- Evidence archived at
  `/home/ubuntu/sito-soak/evidence-c4833dc-invalid-host-poweroff/`; the monitor
  is stopped.
- Historical: the `a9b0928` Coolify run (container `2ba128ae142d...`,
  deployment `aanqyqmh2m0gdveeraiod1xs`, start `2026-11-29T13:51:15Z`) was
  superseded, not passed. The 2026-11-28 `sito-soak:9d78f47` attempt
  (`2026-11-28T21:35:50Z` → `21:43:25Z`) was interrupted by a host shutdown
  after about 8 minutes and is historical only.

Pass condition for any future soak: the container stays healthy with no
unexpected restart, the DNS rewrite and `/health` probes keep succeeding, and
the CSV shows no sustained memory growth, bad rows or error burst across the
accepted window. The H2 waiver is recorded as a release-owner risk acceptance,
not as a green gate.

## Capacity evidence (B6)

The R-19 1M-row/90-day retention, clear and anonymize capacity tests are gated
(`#[ignore]`d) release evidence, not default CI. Re-run on the integrated
2.0.0 tree at `84eb87a` on 2026-11-28 (before the HA-only T10b/T11 merges):

```bash
cargo test -p sito-stats --all-features --lib db::capacity_tests \
    -- --ignored --nocapture --test-threads=1
```

Result: `4 passed; 0 failed; 0 ignored; 172 filtered out`. The suite took
170.40 s and 172.30 s with the fixture database on `/tmp` (WSL2 tmpfs), and
283.42 s and 301.22 s with `TMPDIR` on an ext4 disk. Host: WSL2 Linux
6.18.58.1, 12th-gen i7-12700H (20 logical CPUs), 32 GiB RAM, unoptimized
`test` profile, load average 0.9-6.6. Each storage class was run twice,
serially.

| Scenario | Wall time, tmpfs / ext4 (s) | Rows | Chunk counter | DB size before → after | Peak RSS |
|---|---|---|---|---|---|
| Seed 1M-row / 90-day fixture | 16.0, 13.8 / 13.3, 13.3 | 1,000,000 | — | 454.5 MiB → 213.3 MiB after `VACUUM` | 25.2-27.2 MiB |
| 90-day steady-state retention | 2.12, 2.01 / 3.08, 3.05 | 20,906-21,297 pruned | 49 | 213.3 → 209.7 MiB | 27.4-29.7 MiB |
| `keep_aggregates` clear of the remaining fixture | 38.1, 36.1 / 72.7, 74.2 | 978,703-979,094 | 2,124 | 209.7 → 34.3 MiB | 32.0-34.2 MiB |
| Full 90-day backlog retention, default flag (`false`) | 41.2, 37.3 / 75.4, 74.7 | 1,000,000 | 2,172 | 213.3 → 34.3 MiB | 26.4-28.4 MiB |
| Full backlog with `stats.watermark_skip = true` | 35.2, 36.9 / 93.0, 75.6 | 1,000,000 | 2,172 | — (not printed by the flag-on test) | 26.2-26.4 MiB |
| Backdated 1,000 rows (clear + `VACUUM`) | 0.099, 0.122 / 0.179, 0.161 | 1,000 | 1 | 34.3 → 34.3 MiB | 32.4-32.9 MiB |
| Anonymize a 100,000-row subset | 5.93, 7.68 / 7.14, 6.58 | 100,000 (99,740 changed) | 100 | 21.2 → 20.3 MiB | 18.6-19.2 MiB |

Pass condition and observations:

- Every run asserted exact rollup totals (1,000,000 queries / 200,000 blocked /
  98,408 cached), `deleted + remaining = 1,000,000`, the per-hour 5,000-row
  chunk ceiling (49 / 2,124 / 2,172 / 1) and a bounded peak RSS (18.6-34.2
  MiB). The second connection observed 1,709-2,422 distinct commits per full
  sweep, so the work was committed incrementally.
- The flag-on run is a dense **no-regression** check: 2,160 aggregated hours,
  2,172 chunks, `skipped_hours = 0`, `reopened_hours = 0` and no skip error.
  The default remains `stats.watermark_skip = false`; the wall-time spread is
  storage/run-order/load variance, not a speedup.
- The ext4 sweeps are 1.5-2.6x slower than the tmpfs sweeps because each
  5,000-row chunk fsyncs. Compare samples only within a storage class; neither
  is a production SLA. Every run stayed far below the 600 s crash guard.
- A failure here is release-blocking; do not weaken an assertion to make it
  pass. The fixture and assertions are in
  `crates/sito-stats/src/db/capacity_tests.rs`; the migration guide has the
  sizing guidance in [migration §6](2.0-migration.md#6-database).

## Benchmark evidence (thresholded gate)

`bench.yml` runs nightly and on demand. The 2.0 release checklist requires one
green comparison on the release candidate commit (or a commit from the same
release branch with no benchmark-relevant changes):

```bash
gh workflow run bench.yml --ref <release-commit-or-branch>
gh run list --workflow bench.yml --limit 1
gh run watch <run-id> --exit-status
```

Record the run URL, the `BENCH_ENVIRONMENT` description
(`github-ubuntu-24.04`), the tolerance (`BENCH_TOLERANCE` or the baseline's
stored value; default `0.10`, the 2.0.0 release baseline stores `0.50`), and
any `improved`/`new` lines. `bench.yml` runs
on GitHub-hosted `ubuntu-24.04` only; the committed baseline must be generated
on that same runner class (`update_baseline=true`, download the artifact, commit
it). The checker fails closed on an environment mismatch. A `REGRESSION` line
above the tolerance fails the job (after one retry) and blocks the release
until it is fixed or explicitly re-baselined on GitHub-hosted `ubuntu-24.04`
with a reviewed reason. The checklist records the baseline environment.

**Final recorded result (`c4833dc`, 2026-12-03).** [Run
46508132385](https://github.com/kubaeror/sito-dns/actions/runs/46508132385) is
**SUCCESS** on head `c4833dc`: 34 benchmarks measured,
`BENCH_TOLERANCE=0.50`, `all benchmarks are within tolerance`, and the
documented `+100%` noise entry for
`metrics_contended::observe_query_duration_4_threads`.

**Historical recorded result (`a9b0928`; superseded by the hardening wave).**
[Run 46267502096](https://github.com/kubaeror/sito-dns/actions/runs/46267502096)
passed on **attempt 1** with `all benchmarks are within tolerance`: 34
benchmarks measured, `BENCH_TOLERANCE=0.50`, and the documented `+100%` noise
entry for `metrics_contended::observe_query_duration_4_threads`. The job
completed successfully.

**Historical recorded result (2026-11-27; pre-deferred tree).** [Run
45998874503](https://github.com/kubaeror/sito-dns/actions/runs/45998874503)
on `119e98b` passed on **attempt 1** with `all benchmarks are within tolerance`:
34 benchmarks, `BENCH_TOLERANCE=0.50`, and the baseline `noise` entry (`+100%`)
for `metrics_contended::observe_query_duration_4_threads`. The committed
baseline was generated by GitHub-hosted [run
45992573047](https://github.com/kubaeror/sito-dns/actions/runs/45992573047).
The benchmark policy is fixed by `7cb9775` (retry-once), `ec66274` (noise
allowance and refreshed baseline) and `119e98b` (runner-variance tolerance);
those commits do not change runtime code. The final comparison above on
`a9b0928` supersedes this historical run.

## Docs and migration evidence

A 2.0 release candidate must have a green docs lane. In addition to the internal
link check, the lane runs:

```bash
python3 scripts/check_config_reference.py --github
python3 scripts/test_check_config_reference.py
python3 scripts/check_migration_guide.py --github
python3 scripts/test_check_migration_guide.py
python3 scripts/check_test_matrix.py
python3 scripts/test_check_test_matrix.py
```

The configuration checker must accept every nested config struct, default,
type and legacy raw-section map entry. The migration checker must find a
concrete migration step for every `BC-<n>` ID in
[`docs/2.0-public-api-diff.md`](2.0-public-api-diff.md) in
[`docs/2.0-migration.md`](2.0-migration.md). The test-matrix checker must
resolve every backticked P0/P1 test, script and workflow name in
[`docs/audit6-test-matrix.md`](audit6-test-matrix.md). Record the command
output with the release checklist, alongside the fuzz and benchmark evidence.

## Security review

The `v2.0.0` release includes a security review of the final tree. The H4
**delta review** of the hardening diff is complete on `c4833dc`: verdict
**PASS WITH RESIDUALS**. R-24 (mixed restart-only/hot reload) is fixed in
`55194f8`, R-25 (background publish retry outside the apply lock) is fixed in
`a6ce6fe`, and R-26/R-27/R-28 are accepted/2.1 residuals. The historical H4
review at `39ba6da` and the pre-hardening update at `a9b0928` are not
inherited. Before each release:

```bash
python3 scripts/check_test_matrix.py
python3 scripts/test_check_test_matrix.py
cargo deny check
```

Re-run the Phase 3 review against the final commit and record:

- the reviewer, date and reviewed commit SHA;
- the verdict for open P0 findings (none allowed) and open P1 findings (each
  with an owner, review date and accepted rationale in the review document);
- confirmation that every P0/P1 row in
  [`docs/audit6-test-matrix.md`](audit6-test-matrix.md) still maps to a named
  test or script and that the matrix checker resolves it;
- the `cargo deny check` result, which must match the green `cargo-deny` gate
  in row 4 of the checklist;
- confirmation that the 2.0 claim matrix
  ([`docs/2.0-claim-matrix.md`](2.0-claim-matrix.md)) matches the final tree,
  including anything still deferred.

**Historical recorded result (2026-11-27; pre-deferred tree).** H4 signed off
at `39ba6da` (docs commit `6ebabbc`): no open P0 and only R-1 (DNAME) accepted as
an open P1 with owner DNSSEC maintainer and a 2027-01-31 review date.
`cargo deny check` was clean. The H3 DNAME acceptance, H6 version bump, H7/H8
upgrade E2E, installer and archived-installer E2E, local Gate 11 root lane and
the thresholded benchmark gate were green on that earlier tree and were
re-run green on `a9b0928`; those results are historical after the hardening
wave. On `c4833dc` H1 is green (run 46508137849) and H2 is waived, not green.
H10 and the tag-time E4/E5/image-signature/live-smoke runs later passed for the
published `v2.0.0` release (run 47247375431; E5 run 47248855337).

**Final H4 delta (`c4833dc`, 2026-12-03): PASS WITH RESIDUALS.** No open
Critical or Important finding in the delta from `a9b0928`. R-24 and R-25 are
fixed with named regression tests; R-26 (legacy identity-less `ha_state.toml`),
R-27 (best-effort post-rename parent fsync) and R-28 (root-owner test skip /
final-JSON test isolation) remain accepted 2.1 residuals. R-1 DNAME remains the
only accepted open P1. The full detail and residual register are in
[`docs/phase3-security-review.md`](phase3-security-review.md#13-residual-risk-register).

**Historical H4 update (delivered at `a9b0928`; superseded).** The review of the
pre-hardening runtime tree found no Critical finding and one Important
(predictable HA distribution backup temp), fixed in `78fc832` (unique
`O_CREAT|O_EXCL|O_NOFOLLOW` same-directory temp, `0600` verification, atomic
rename, and `O_NOFOLLOW` owner-only restore). That verdict does not cover the
hardening diff. The whole-branch review's Important CI allowlist site was fixed
in `61dd0e8` and the release-tree identities in `5838efc`.

An open P0, an unowned P1, or a claim that no longer matches the tree blocks the
release.

## Post-release monitoring (first 24–72 hours)

A release is not finished when the workflow turns green. Watch these
signals after publishing `v2.0.0` (and any later 2.0.x release),
and keep the previous stable binary/config backup ready for rollback:

| Area | Signal | Where | Rollback trigger |
| --- | --- | --- | --- |
| DNS availability | Query error/SERVFAIL rate, listener readiness, `/health` 503s | Prometheus, `/api/v2/status`, `sito healthcheck` | Sustained SERVFAIL/503 growth not explained by an upstream outage |
| DNSSEC | `sito_dnssec_bogus_total`, secure/insecure counts, validation fetch failures | Prometheus, query log | Bogus rate jumps on names that validated before 2.0 |
| ACME/TLS | Certificate expiry, renewal failures, readiness reasons, all-transport reload | `/api/v2/status`, ACME logs | Certificate near expiry or a transport serving a stale pair |
| HA | `protocol_mismatch`, divergence, lag, `queued` vs `connected_no_delivery`, slave `Synced` | `/api/v2/ha/status`, `/api/v2/ha/slaves`, metrics | A slave cannot reach `Synced` or divergence persists after a resync |
| Filtering | Zero-yield lists, reload errors, `degraded_groups`, rule count | `/api/v2/integrations/lists`, status page, logs | A list reload empties blocking or a group loses its previous snapshot |
| Runtime | 429/503 rate, cache hit ratio, upstream RTT/errors, query-log drops | Prometheus, dashboard | A sustained latency/error regression or dropped query-log batches |
| Supply chain | Image digest/signature, archive checksums, SBOM | `docs/release-verification.md` above | A published artifact does not verify |

The Grafana dashboard (`contrib/grafana/sito-dashboard.json`) and
[`docs/runbook-ha.md`](runbook-ha.md) contain the panel and recovery
procedures. Record the monitoring window, the on-call observer, any anomaly,
and the decision (continue, patch, or roll back) in the release checklist.

## If verification fails

- **`verify-tag` failed**: nothing was published. Delete the incorrect tag and
  push a tag that matches `Cargo.toml`, or bump the workspace version. Never
  reuse a tag that already produced release assets.
- **A download, checksum, or artifact E2E verification failed**: nothing
  reaches `docker-build-push`, so no image is published and the staged release
  stays a draft. Fix the cause and use a new tag (for example a new patch or
  prerelease suffix).
- **A signature or SBOM generation failed**: the failure is in
  `sbom-and-release`, before the draft is created, so nothing is published at
  all. Fix the cause and use a new tag.
- **Post-push verification failed**: the image may already be in GHCR, but the
  workflow is red and the release stays a draft. Treat the image as unpublished:
  remove the affected tag(s)/digest from GHCR, fix the problem, and publish
  again with a new tag. Do not leave `latest` pointing at an unverified digest.
