# CI and Release Workflows

This document is the operational runbook for the GitHub Actions setup in
`.github/workflows/`. It describes which lane runs for which change, the
required check and branch-protection step, the runner and container-runtime
pins, the release pipeline, the PR vs nightly/release split for fuzzing and
benchmarks, the action pin policy, and the monthly runner-minute budget.

## Workflow map

| Workflow | File | Triggers | Purpose |
|---|---|---|---|
| **CI** | `ci.yml` | `pull_request` to `main`, `push` to `main`, `merge_group`, `workflow_dispatch` (`full`) | Classifies the change set and runs `clippy` (formatting and lints), `test` (workspace tests, doctests, the coverage floor and the LCOV artifact), the three-target `build` matrix, `ha-matrix`, `openapi`, `contrib`, `defaults`, `bench-build`, `fuzz-build`, `hygiene` (machete/udeps/layering), and the reusable `docs-check`, `container-check`, `security-check` lanes. Publishes the single required check `ci-gate`. |
| **Docs** | `docs.yml` | `workflow_call` from CI, `push` to `main` on docs/workflow paths, `workflow_dispatch` | Runs the configuration-reference nested/default/type/map check, the migration-guide breaking-change check, the internal Markdown link checker, the P0/P1 test-matrix name check, and the pinned `actionlint` container for `.github/workflows/**`. |
| **Container** | `container.yml` | `workflow_call` from CI and Weekly, `push` to `main` on container paths, `workflow_dispatch` | Validates both Compose files, builds/smoke-tests the development `Dockerfile`, and builds `Dockerfile.release` with stub binaries. |
| **Security** | `security.yml` | `workflow_call` from CI and Weekly, `push` to `main`, `workflow_dispatch` | Runs `cargo-deny check`. |
| **Weekly Quality** | `weekly.yml` | Sunday at 03:00 UTC (`schedule`), `workflow_dispatch` | Release-mode tests plus the reusable Container and Security workflows. Benchmarks moved to `bench.yml`. |
| **Fuzz** | `fuzz.yml` | Nightly at 04:17 UTC (`schedule`), `workflow_dispatch` (`fuzz_seconds`, `shards`) | Builds and runs the five cargo-fuzz targets with their checked-in corpus and dictionary on GitHub-hosted `ubuntu-24.04`. Default smoke is 600 s per target; the 24-hour release checklist is `fuzz_seconds=17280` with `shards=5` (five 4.8-hour shards per target, ≈24 target-hours aggregate). Uploads corpus/artifacts on failure. |
| **Bench** | `bench.yml` | Nightly at 05:42 UTC (`schedule`), `workflow_dispatch` (`update_baseline`) | Runs the workspace Criterion suite and fails when a benchmark is slower than the committed tolerance (`benches/baseline.json`; the 2.0.0 baseline stores 50% because shared GitHub-hosted hosts vary by 20–35%, with retry-once). `update_baseline=true` writes and uploads a replacement baseline. |
| **HA Ownership (root)** | `ha-ownership.yml` | `workflow_dispatch`, Sunday at 06:00 UTC (`schedule`) | Runs the root-only `scripts/test-ha-ownership-root.sh` under `sudo -E` with `PATH`, `CARGO_HOME`, `RUSTUP_HOME` and a workspace target dir preserved. Manual/weekly 2.0 release evidence for the HA key-ownership handoff; never part of `ci-gate` or a pull-request lane. |
| **Release** | `release.yml` | Push of a `v*` tag only | Verifies the tag and the release branch/checks, builds and signs the three release archives, stages a draft GitHub release, verifies the artifacts, publishes the multi-arch container image and scans every promised platform, and finally publishes the release. |
| **Artifact E2E** | `artifact-e2e.yml` | `workflow_call` from Release, `workflow_dispatch` with a tag | Re-downloads a staged draft or published release and verifies checksums, signatures, and execution of every architecture in the release runtime image. |
| **Archived installer E2E** | `archive-installer-e2e.yml` | `workflow_dispatch`, Monday at 04:00 UTC (`schedule`) | Downloads the real published v1.9.5 archive, verifies SHA-256 and cosign, installs it with the archive's own installer behind a fake systemctl, and runs the current installer upgrade plus rollback. Network-gated and manual/weekly; never part of `ci-gate` or a pull-request lane. |

`release.yml` deliberately has no `workflow_dispatch`: GitHub mints the OIDC
identity from the ref that started the run, and both the installer and the
self-updater only accept the identity `release.yml@refs/tags/*`. Signing from a
branch would produce artifacts that cannot be verified. Use
`artifact-e2e.yml` to re-verify an existing release without publishing.

## Which lane runs for which change

`ci.yml` classifies each pull request once in the `changes` job with
`dorny/paths-filter`. The heavy jobs consume the `code`, `api`, and `contrib`
outputs. Container, dependency, and workflow-path checks are reusable workflows
that `ci.yml` calls on pull requests (`container-check`, `security-check`,
`docs-check`) and that also run on `main` pushes when their paths match. They are
part of the required `ci-gate` check, not separate advisory workflows.

| Change | Lanes that run |
|---|---|
| Docs only (`docs/**`, `**/*.md`, `LICENSE`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, issue/PR templates) | `ci.yml`: `changes`, `docs-check`, `security-check`, `ci-gate`. `docs-check` calls `docs.yml`, which runs `meta` (config-reference nested/default/type/map checks when the reference or checker changes; the migration-guide breaking-change check; the internal link check over the repository's tracked Markdown; and the P0/P1 test-matrix name check). `security-check` calls `security.yml` (`cargo-deny`) on every PR/merge group, including docs-only changes. No Rust or Docker lanes. The `docs/openapi.json` exception below runs `openapi`. |
| Code (`crates/**`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `rustfmt.toml`, structural-size scripts, `benches/**`, `fuzz/Cargo.toml`, `fuzz/fuzz_targets/**`, `fuzz/corpus/**`, `fuzz/dictionaries/**`, `fuzz/.gitignore`, and `docs/large-functions.md`) | `ci.yml`: `changes`, `clippy` (including `cargo fmt --all --check`), `test` (including the `cargo llvm-cov` measurement, doctests and LCOV upload), `build` (x86_64, aarch64, armv7), `ha-matrix`, `bench-build`, `fuzz-build`, `hygiene`, `docs-check` (the config-reference and test-matrix checkers run once here), `security-check`, `ci-gate`. |
| OpenAPI spec only (`docs/openapi.json` without crate changes) | `ci.yml`: `changes`, `openapi`, `ci-gate`; `docs-check` also runs because the path is under `docs/`. |
| API crate (`crates/sito-api/**`) | Full code lane. `openapi` is skipped because `test` already regenerates and diffs the spec. |
| Contrib/scripts (`contrib/**`, `scripts/**`) | `ci.yml`: `changes`, `contrib`, `ci-gate`. `contrib` runs `shellcheck` on the installer and release helpers, the AdGuard converter fixture test, the offline archived-installer wiring test (`scripts/test-installer-archive-e2e.sh`), and the release-helper tests. The network archive E2E is not run here. The `test` lane runs the fuzz-manifest and benchmark-regression script tests when `scripts/**` changes. |
| Container (`Dockerfile`, `Dockerfile.*`, `.dockerignore`, `docker-compose*.yml`, `config.example.toml`, `contrib/systemd/**`) | `ci.yml`: `changes`, `container-check`, `defaults`, `ci-gate`. `container-check` calls `container.yml` (`compose` syntax validation, `smoke`, and `release-image`); the static compose/systemd defaults regressions are owned once by `defaults`, which also runs for `contrib/install.sh`, `docs/installation.md`, and the two check scripts. |
| Dependencies (`Cargo.toml`, `Cargo.lock`, `deny.toml`, `rust-toolchain.toml`) | `ci.yml`: the code lane plus `security-check`, `hygiene`, `ci-gate`; `security-check` calls `security.yml` (`cargo-deny`). `security-check` also runs on every pull request and merge group, independent of this filter, because a new advisory can affect an unchanged dependency set. `Cargo.*` and the toolchain also match the code classifier, so the full code lane runs as well. |
| Workflow files (`.github/workflows/**`) | `ci.yml`: `changes`, `docs-check`, `ci-gate`; `docs-check` calls `docs.yml` (`meta` with the Markdown link check and `actionlint`). |
| Mixed changes | Union of the matching lanes. |

No automatic lane runs the root-gated HA certificate ownership test; it lives
in the separate `ha-ownership.yml` manual/weekly workflow and is never a
required PR check. See [Root-gated HA certificate ownership lane](#root-gated-ha-certificate-ownership-lane).

The normal `test` lane also runs the bounded `proptest` suites in
`crates/sito-core/tests/domain_properties.rs` and
`crates/sito-filter/tests/parser_properties.rs` (96/64 cases each). They are
deterministic and fast enough for every pull request, so they need no separate
workflow or check; `docs/test-harness.md` documents the harness, clock, waits
and fixtures they use.

The same lane runs `crates/sito-stats/tests/prometheus_exposition.rs`, which
parses `MetricsRegistry::render_prometheus` with the real `prometheus-parse`
crate and asserts every sample belongs to a HELP/TYPE family and that no two
samples name the same series. A malformed or duplicate metric therefore fails
`cargo test`, not only a reviewer's eye.

The `test` lane also runs the fast structural checks for the two long-running
gates: `python3 scripts/check-fuzz-targets.py` (manifest, five target sources,
seed corpus and gitignore) and `python3 scripts/test_check_bench_regression.py`
(parser/tolerance/exit-code fixtures). The long workloads themselves run in
`fuzz.yml` and `bench.yml`.

`docs/openapi.json` matches both the `docs/**` filter and the `api` filter, so
it runs the `openapi` job and the docs lane. A change to
`scripts/check_config_reference.py` is also matched by the docs lane and runs
the `meta` configuration-reference check. Independently of paths, every pull
request pays the small `changes` + `ci-gate` overhead (roughly 1–2 minutes).

`actionlint` discovers and lints `.github/workflows/**` only. It does not lint
composite actions in `.github/actions/**` (there is no such directory today).
If composite actions are added later, add a dedicated validator for them rather
than relying on `actionlint`.

### Documentation checkers

Four dependency-free Python checks protect the docs contract:

| Checker | What it proves | Fast regression fixtures |
|---|---|---|
| `scripts/check_config_reference.py --github` | Every top-level and nested (`[[tls.sni_certs]]`, `[[upstream.per_domain]]`, `[[filtering.lists]]`, `[[clients.entries]]`, `[clients.groups.<name>]`, `[[clients.groups.<name>.blocked_services]]`, `[[rewrites.entries]]`, `[integrations.lists.categories.<name>]`) config field is documented with the right type, default and required/optional status. It also checks the legacy raw-section key allowlists (`[clients]`, `[rewrites]`, `[ha]`, `[integrations]`) against `crates/sito-core/config-v1-to-v2-map.toml` and verifies every kept map path / deprecated alias target is documented. A missing doc file or malformed map **fails closed** with exit 1. `--github` prints one `::error::` line per failure. | `python3 scripts/test_check_config_reference.py` (nested key/default/type/required drift, unknown map path, alias target, corrupt map, missing doc, concise annotations). |
| `scripts/check_migration_guide.py --github` | Every stable `BC-<n>` breaking-change ID declared in `docs/2.0-public-api-diff.md` has one row in the `docs/2.0-migration.md` breaking-change index with a concrete migration step and an affected doc/test. Duplicate IDs, placeholder steps and a missing index fail closed. | `python3 scripts/test_check_migration_guide.py` (missing ID, empty step, duplicate, missing table/diff, concise annotations). |
| `scripts/check_markdown_links.py --github` | Every repository-local Markdown link and heading anchor resolves. External URLs are never fetched, so the check is deterministic. | — |
| `scripts/check_test_matrix.py --github` | Every backticked named test, script and workflow in the "Named test / check" column of `docs/audit6-test-matrix.md` still resolves. A renamed test or deleted script cannot silently turn a P0/P1 security claim into prose. | `python3 scripts/test_check_test_matrix.py` (missing test, missing path, ignored identifier, annotation shape). |

The `docs-check` lane runs the configuration-reference checker and its
fixtures for code changes as well as when the reference or checker changes,
and runs the migration, link and test-matrix checks on every docs change. All
four are cheap enough to also run locally before pushing.

The migration checker only validates IDs that already exist in the public API
diff. It cannot infer that a new change is breaking: when adding one, assign a
new `BC-<n>` in `docs/2.0-public-api-diff.md` first, then add the migration row.
A breaking change without an ID is a review responsibility, not a checker
failure.

A docs-only pull request therefore costs roughly the two small `ci.yml` jobs
(`changes`, `ci-gate`), the `docs-check` job, and the `cargo-deny`
`security-check` lane, not a Rust rebuild. The one exception is a change to
`docs/openapi.json`, which also runs the `openapi` job.

### Behavior on `push` to `main`

The heavy `ci.yml` jobs run on a push to `main` when their path filter matches,
so `main` itself is continuously verified: `clippy` (formatting and lints),
`test` (including the coverage floor), `build` (three targets), `ha-matrix`,
`bench-build`, `fuzz-build`, `hygiene`, and `ci-gate`. This satisfies the
WP-1.9 requirement that tests/clippy/fmt/deny run on `main` and on pull
requests. The path-filtered `docs.yml`, `container.yml`,
and `security.yml` workflows also run on `main` pushes when their paths match.

The cost of a main merge is therefore a second heavy code lane. If the runner
budget is tight, gate merges through the pull request (or merge queue) and use
the nightly fuzz/bench workflows for the long evidence; the main-push run
remains the post-merge proof.

`merge_group` is a first-class trigger, so merge-queue runs execute the same
heavy jobs as a pull request. A direct push to `main` is still not a substitute
for PR validation: protect `main` and merge through pull requests.

### Concurrency

Each workflow cancels superseded runs for the same pull request or ref
(`ci-<pr-or-ref>`, `docs-…`, `container-…`, `security-…`). Pushing a new commit
to a PR therefore cancels the previous in-flight CI run instead of paying for
both. `weekly.yml` uses `cancel-in-progress: false` so a scheduled run is never
truncated by a manual dispatch.

## Running every heavy lane: `ci:full`

Sometimes a change is docs-only but still needs the Rust lane, for example
after a toolchain bump or when debugging an infrastructure change. Two
overrides force the heavy `ci.yml` jobs even when the classifier says `code` or
`contrib` is false:

- Add the `ci:full` label to a pull request **and then push a commit**. The
  label must be present in the event payload when the run starts, so the push
  must create a new `synchronize` event after the label is applied.
- Run **CI → Run workflow** with `full` checked
  (`workflow_dispatch` input `full=true`). This is a branch-level run of the
  selected ref, not a run of the pull request payload.

The override applies to the code jobs (`clippy`, `test`, `build`, `ha-matrix`,
`openapi`, `contrib`, `defaults`, `bench-build`, `fuzz-build`, `hygiene`)
and to the reusable gate jobs `docs-check`, `container-check`, and
`security-check`.
It only matters for pull-request and `workflow_dispatch` runs. A push to `main`
already runs the same path-filtered heavy jobs, so `force` does not change a
main-push run. The classifier reads
`github.event.pull_request.labels` when the run starts. A plain **Re-run jobs**
replays the original event payload and does **not** pick up a label added
afterwards, so `force` stays false. If the label was added after the last push,
push another commit (or otherwise create a new pull request event) to apply it.
No workflow change is required for this procedure.

The override is implemented through `ci.yml`; it does not change the standalone
`push` runs of the reusable workflows. To run a lane on demand without the
label, dispatch `docs.yml`, `container.yml`, or `security.yml` directly from the
Actions tab; all three accept `workflow_dispatch`. The weekly run exercises the
container and security lanes together.

## Structural size budgets

The `test` job enforces the WP-1.5 module boundaries in addition to the unit
tests:

```bash
bash scripts/check-file-size.sh      # no production Rust file > 2,000 lines
bash scripts/check-function-size.sh  # no production fn > 200 lines unless documented
```

Both scripts share `scripts/rust_size.py`. "Production" excludes
`#[cfg(test)]` items (including sibling `tests.rs` files marked with a genuine
leading `#![cfg(test)]` attribute) and the test-only crates `sito-test` and
`sito-test-support`. Cargo `tests/`, `benches/`, and `examples/` targets and
parent-gated `src/tests/` modules are also test code, not production.

Attribute detection runs on masked source, so `#[cfg(test)]` or
`#![cfg(test)]` mentioned in a comment or string cannot hide production code.
`python3 scripts/test_rust_size.py` pins those forms with checked-in fixtures
and threshold cases. The function check reads `docs/large-functions.md`; a
function over 200 lines without a matching `(file, function)` row fails CI.
Changes to either script, the helper, or the exception list are classified as
code changes so the test lane re-runs them.

## HA feature matrix

`sito`, `sito-api` and `sito-test` make HA optional. The default source build
does **not** link `sito-ha`; the workspace `test` and `clippy` lanes use
`--all-features` and therefore also cover HA. The `ha-matrix` job pins the
default no-HA graph and the enabled surface on every code change:

| Lane | Command | What it proves |
|---|---|---|
| Absence guard | `cargo tree -p sito -p sito-api -p sito-test --no-default-features --locked` must not contain `sito-ha` | The default binary, API and test harness cannot silently acquire the HA implementation. |
| Default `sito` | `cargo test -p sito --locked` | The no-HA binary's unit tests, including config rejection, pass. |
| HA `sito` | `cargo check -p sito --features ha --locked` | The enabled binary still compiles against `sito-ha`. |
| Default `sito-api` | `cargo test -p sito-api --no-default-features --locked`; `cargo check -p sito-api --no-default-features --locked` | No-HA config validation and the stub routes stay green. |
| HA `sito-api` | `cargo check -p sito-api --features ha --locked` | The real HA handlers compile. |
| Default `sito-test` | `cargo test -p sito-test --no-default-features --locked` | Non-HA acceptance tests compile and pass. |
| HA `sito-test` | `cargo check -p sito-test --features ha --tests --locked` | The HA acceptance tests and fixtures compile. |

`cargo check` only compiles the enabled surface; it does not run tests. The HA
acceptance suites themselves run in the workspace `test` lane, which builds
with `--all-features`.

Coverage is no longer a separate lane. The `test` job runs the workspace suite
once with `cargo llvm-cov` instrumentation, so feature-gated HA code is both
exercised by the tests and measured by the report. `clippy` checks formatting and
every target, and `test`, `clippy` and `bench-build` all use `--all-features`;
the release image uses the explicit `embed-ui,ha,mimalloc` set. The `ha-matrix`
job is the only lane that proves the default graph has no `sito-ha` edge while
also compiling both sides of the feature gate. Official release archives and
the container image build `embed-ui,ha,mimalloc`; the `Dockerfile` comments
record that this preserves feature parity with those archives. The internal
`sito-api/ha` feature is an implementation detail of `sito/ha`; enabling it
directly without `sito/ha` is unsupported.

## Root-gated HA certificate ownership lane

`scripts/test-ha-ownership-root.sh` runs
`test_m8_root_owned_key_chown_activates_ha` from `sito-test`'s m8 acceptance
suite. The test creates root-owned 0600 certificates, proves uid/gid 65532
(the runtime identity) cannot read the key, performs the documented `chown`,
and then starts the real mTLS listener as that identity and waits for `/health`
and `/api/v2/ha/status` to report ready. It needs root for the ownership
changes, so it cannot run in the ordinary workspace `test` lane.

`ha-ownership.yml` is the only lane that runs it:

- `workflow_dispatch` is the release-gate trigger; a Sunday 06:00 UTC
  `schedule` run catches environment or wrapper drift between releases.
- `runs-on: ubuntu-24.04`, `timeout-minutes: 30`, `permissions: contents: read`.
- Checkout and the Rust toolchain use the same pinned action SHAs and 1.99.1
  toolchain as `ci.yml`.
- The lane resolves a non-empty `CARGO_HOME`/`RUSTUP_HOME`, then invokes the
  wrapper as
  `sudo -E env PATH=... CARGO_HOME=... RUSTUP_HOME=... CARGO_TARGET_DIR="$GITHUB_WORKSPACE/target" bash scripts/test-ha-ownership-root.sh`.
  Without that environment root would look in `/root/.cargo` and
  `/root/.rustup` and miss the installed toolchain.
- There is no `continue-on-error`, no job condition, and no `|| true`.

The wrapper also fails closed. It refuses any effective uid other than 0,
enables the `ha` feature (the `m8_acceptance` target is
`#![cfg(feature = "ha")]` and would otherwise be an empty binary), uses
`--locked`, and requires exactly one `test result: ok. 1 passed` line. A
zero-test filter, a non-root runner, or a skipped test therefore fails the job
instead of producing a green run.

This lane is intentionally **not** part of `ci-gate`, a pull-request trigger,
or the merge queue. A manual or scheduled run is the evidence:

```bash
gh workflow run ha-ownership.yml --ref <release-commit-or-branch>
gh run list --workflow ha-ownership.yml --limit 1
gh run watch <run-id> --exit-status
```

Locally, run `sudo bash scripts/test-ha-ownership-root.sh` from the repository
root. Record the run URL, commit SHA, the non-root runner uid, and the
`running 1 test` / `1 passed` lines in the release checklist. The static policy
test `bash scripts/test-ha-ownership-workflow.sh` runs in the `contrib` job and
asserts the trigger shape, `sudo -E` environment, pinned actions, absence of
`continue-on-error`, and that the lane never enters `ci.yml`.

## Error-swallowing allowlist

`bash scripts/check-error-swallowing.sh` enforces the D14 reviewed allowlist.
`scripts/find-error-swallowing.py` scans production Rust sources (inline
`#[cfg(test)]` items and `tests/` targets are skipped) for `let _ =`/`.ok()`
around security/config-apply/persistence/readiness calls: secret writes,
`persist`/`publish`/`save`/`store`, `reload`/`flush`/`shutdown`, `lease`/
`bootstrap`, `readiness`/`health`, `lock`/`unlock`, `read`/`load`, and the
existing fsync/rename/remove-file patterns. The scanner joins a statement until
its parentheses/brackets balance and the terminating `;` is reached, so
multi-line swallows are detected; formatting macros are excluded so their
arguments are not mistaken for the swallowed operation.
`scripts/test-error-swallowing.py` pins those fixtures and runs from the
checker. Every flagged site must be handled with a typed error or listed in
`scripts/error-swallowing-allowlist.txt` with a reason in
`docs/audit6-best-effort.md`.

## Fuzz, coverage, dependency hygiene and benchmark lanes

WP-1.9 adds the PR-side gates below and moves the long-running evidence to
nightly/release workflows. Coverage is no longer a separate lane: the `test`
job measures the workspace once and owns the floor and the LCOV artifact. This
is the D14/P-7 split: expensive or environment-sensitive work is a
release-checklist item, while a PR still proves the mechanism compiles and the
cheap checks pass.

| Lane | Trigger | Command | Why it is safe for PRs |
|---|---|---|---|
| `bench-build` | Code change | `cargo bench --workspace --all-features --locked --no-run` | Compiles every Criterion target; does not measure. |
| `fuzz-build` | Code or `fuzz/**` change | `RUSTUP_TOOLCHAIN=nightly-2026-11-04 cargo +nightly-2026-11-04 fuzz build --target x86_64-unknown-linux-gnu` and the pinned `cargo fmt` check | Builds the five targets with a pinned nightly and the gnu target (ASan is incompatible with a musl-host toolchain) and checks their formatting; does not fuzz. |
| `hygiene` | Code or dependency change | `cargo machete`; `cargo +nightly-2026-11-04 udeps --workspace --all-targets`; `bash scripts/check-runtime-layering.sh` | Deterministic dependency-graph and layering checks. |
| `test` (coverage) | Code change | `cargo llvm-cov --workspace --all-features --locked --summary-only --fail-under-lines "$MIN_LINE_COVERAGE"`, then `cargo test --workspace --all-features --locked --doc` and `cargo llvm-cov report --lcov --output-path target/lcov.info` | Runs the workspace suite once with instrumentation, enforces a configurable line floor, runs the explicit doctest step, and uploads the LCOV report. |

The coverage floor defaults to **85%** and is configurable with the
`MIN_LINE_COVERAGE` repository variable (`vars.MIN_LINE_COVERAGE || '85'` in
`ci.yml`). The full workspace measured **88.22% lines** (and 85.97% functions)
on the WP-1.9 development host; 85 leaves a small platform-noise margin while
still failing a real regression. Raise the variable as coverage improves;
lowering it needs a reviewed reason.

The `test` lane owns the measurement, the floor, the explicit doctest step and
the `coverage-${{ github.run_id }}` LCOV artifact. `cargo llvm-cov` does not run
doctests, so the lane runs `cargo test --workspace --all-features --locked --doc`
separately. The LCOV report step and the artifact upload both run with
`if: always()`, and the upload uses `if-no-files-found: warn`. The summary text
is always teed to `target/llvm-cov-summary.txt`; `target/lcov.info` is present
whenever the instrumented run produced profile data, so a regression can usually
be inspected without re-running.

`hygiene` installs `cargo-machete` and `cargo-udeps` at pinned versions.
`cargo-machete` checks the declared dependency edges; `cargo-udeps` compiles
every target on the pinned nightly. A new unused dependency fails the PR and
the `main`-push code lane; it is not part of the weekly workflow. The same lane
runs `bash scripts/check-runtime-layering.sh`, which fails if `sito-runtime`
reaches `sito-transport` through normal dependencies.

The Prometheus exposition parser check is not a separate job: it is an
integration test in `sito-stats`, so the `cargo llvm-cov` run in the `test` lane
executes it on every code change. See
`crates/sito-stats/tests/prometheus_exposition.rs`.

Before Phase 3 the scheduled `fuzz.yml` matrix was invalid and scheduled runs
did not execute. The workflow now builds a target × shard matrix in a
`prepare` job; the nightly smoke uses one shard, and the 24-hour checklist uses
`shards=5` with `fuzz_seconds=17280`. The final H1 campaign on `c4833dc`
([run 46508137849](https://github.com/kubaeror/sito-dns/actions/runs/46508137849))
completed green: 1 matrix-prepare + 25/25 fuzz shards, 17,280 s each, zero
crash artifacts. The historical `39ba6da` run is background only. H1 remains a
final-tag checklist item, not a PR gate.

### PR vs nightly/release split

| Evidence | PR | Nightly | Release checklist |
|---|---|---|---|
| Fuzz targets compile | `fuzz-build` | Builds again before running | Required |
| Fuzz execution | Not run | 600 s per target, 1 shard (`fuzz.yml`, 04:17 UTC) | 5 shards × 17,280 s per target (≈24 target-hours) on GitHub-hosted runners |
| Benchmark compile | `bench-build` | Runs the full suite | Required |
| Benchmark threshold | Not run | `bench.yml` compares to `benches/baseline.json`; above the committed tolerance fails (2.0.0: 50%, retry-once) | Required |
| Coverage | `test` (`cargo llvm-cov`), 85% line floor | Same `test` lane on code changes | Required through green `ci-gate` ancestry |
| machete/udeps/layering | `hygiene` | Same lane on code changes | Required through green `ci-gate` ancestry |

The 24-hour fuzz run and the thresholded benchmark run are **release-checklist
items** (D14). Their logs and artifacts are recorded in
`docs/release-verification.md`; a release tag is still gated by `ci-gate` and
`cargo-deny` on the tagged commit, so a release cannot be published from a
commit that never passed the PR lanes.

### Benchmark baseline

`benches/baseline.json` stores Criterion median estimates (nanoseconds) for
every benchmark, generated by `scripts/save-bench-baseline.sh`. The gate
`scripts/check-bench-regression.py` reads
`target/criterion/**/new/estimates.json`, compares each median, and exits 1
above the tolerance. The tolerance comes from the baseline's `tolerance` field
unless `--tolerance` / `BENCH_TOLERANCE` overrides it (default 10%; the 2.0.0
release baseline stores 50% because shared GitHub-hosted hosts varied by
20–35% between identical runs). A missing estimate fails closed unless
`--allow-missing` is passed for a deliberate benchmark rename.

The absolute medians are environment specific, so the checker fails closed on
an environment mismatch: the baseline's `environment.description` must equal
`--environment`, `BENCH_ENVIRONMENT`, or the automatic host description. The
only escape hatch is the explicit, documented `--reference-only` flag, which
prints a warning and must never be used by the nightly gate.

`bench.yml` retries a failed comparison once (G5): a shared GitHub-hosted
runner can make a contended benchmark swing by more than 2x between identical
runs, while a real regression fails both attempts. The baseline's optional
top-level `noise` map grants a larger allowed slowdown to a named benchmark
whose measurement is dominated by scheduler noise; the global tolerance stays
the floor for every other benchmark. The only current entry is
`metrics_contended::observe_query_duration_4_threads`, a diagnostic
same-label contention benchmark whose correctness is covered by the
concurrent-update test. Do not add a noise entry to hide a real regression;
each entry needs a measured variance rationale and a reviewed commit.

`bench.yml` runs on GitHub-hosted `ubuntu-24.04` only — no self-hosted runner
label is required. It passes `--environment "github-ubuntu-24.04"`, so a
baseline from a different host fails immediately with an instruction to
regenerate rather than producing a false-green or false-red comparison. The
committed baseline records `environment: github-ubuntu-24.04` and the nightly
thresholded gate is **active**. To regenerate it, dispatch `bench.yml` with
`update_baseline=true`, download the `bench-<run_id>` artifact, and commit its
`benches/baseline.json`. A local comparison on different hardware must use
`--reference-only` and is not the release gate. Do not regenerate the baseline
to make a real regression pass; a re-baseline needs a reviewed reason and the
GitHub-hosted artifact.

The exact nightly and manual commands are:

```bash
# Nightly (bench.yml, cron 42 5 * * *) / manual comparison against the baseline
gh workflow run bench.yml
# Equivalent local steps on the GitHub-hosted runner class:
cargo bench --workspace --all-features --locked
python3 scripts/check-bench-regression.py \
  --github --environment github-ubuntu-24.04

# Regenerate the baseline on the same runner class (uploads bench-<run_id>)
gh workflow run bench.yml -f update_baseline=true
gh run download <run_id> -n bench-<run_id>   # then commit benches/baseline.json
```

The committed baseline was regenerated on 2026-11-27 from GitHub-hosted run
45992573047 (34 benchmarks, including
`filter_compile::wildcard_set_3_batches`) and committed in `ec66274`; no local
measurement was used to edit it. Retry-once and the documented noise entry
followed in `7cb9775`/`ec66274`, and the final runner-variance tolerance was
committed in `119e98b`. The 2.0.0 pre-tag comparison then passed on `119e98b`
(run 45998874503, attempt 1, 50% tolerance with the documented noise entry), so
the wildcard benchmark is thresholded, not informational.

### Load-robust compile timing

Performance bounds inside unit tests must not depend on unrelated host load.
The `sito-filter` regression test
`test_pathological_wildcard_set_compiles_in_bounded_batches` compiles three
full `REGEX_BATCH_SIZE` wildcard batches. It used to assert `elapsed < 60 s` of
wall time. On an idle host the healthy **debug** build takes ≈12 s, but under
six concurrent builds it took 78–118 s of wall time and failed although the code
was fine. Wall time measures scheduler delay, not compile work.

The test now:

- samples the compiling thread's CPU time with
  `clock_gettime(CLOCK_THREAD_CPUTIME_ID)` and fails above a **60 s CPU
  budget**. This is the old gate's numeric bound, now measured as CPU time:
  this workload is single-threaded and CPU-bound, so CPU≈wall when unloaded and
  the effective threshold is not loosened. The budget is ≈5× the ≈12 s debug
  cost and ≈2× the ≈32 s observed on a heavily loaded 20-core host, so load
  cannot trip it; a return to the pre-batching superlinear build, which
  consumed minutes of CPU, still fails.
- runs the build on a worker thread and waits with `recv_timeout` on a
  **600 s hang guard**, so a deadlock or a compile that never returns actually
  fails the test instead of blocking the suite until the CI job timeout. The
  guard is not the performance signal.
- keeps every correctness assertion: `has_regex`, exactly three batches, zero
  dropped patterns, and the first/last rule reachable through matching.

The helper lives in `crates/sito-filter/src/structures/timing.rs` and is
covered by `thread_cpu_time_tracks_cpu_work_but_not_sleep`, which also asserts
that sleeping does not accrue thread CPU time (the property that removes the
load flake). On Unix a failed `clock_gettime` fails the test rather than
silently skipping the CPU gate. Non-Unix hosts have no portable thread CPU
clock: only the hang guard applies there, and this repository's CI and
benchmark runner are Ubuntu-only, so no non-Unix performance bound is claimed.
The new benchmark is also informational until the next re-baseline (above).

`cargo bench -p sito-filter --all-features --bench lookup` also measures
`filter_compile::wildcard_set_3_batches` — the same three-batch compile
workload, with pattern registration outside the timed region — for the nightly
comparison. Do not replace the CPU bound with a larger wall-clock threshold:
that would restore the flake without measuring compile work.

## Required check and branch protection

`ci-gate` is the single check that should be required for `main`. It depends on
`changes`, `clippy`, `test`, `build`, `ha-matrix`, `openapi`, `contrib`,
`docs-check`, `container-check`, `security-check`, `bench-build`, `fuzz-build`,
`hygiene`, and `defaults`, and fails if any of them reports `failure`
or `cancelled`. Jobs that
were skipped because their paths did not change count as success, which is what
lets a docs-only PR merge without a Rust run. Requiring every individual job
instead would make docs-only PRs wait on checks that are intentionally absent.

Branch protection is a **manual repository setting**. This change and the
workflow files do not modify repository settings. A repository administrator
must enable it once:

1. Open **Settings → Branches** (or **Settings → Rules**) and create a rule for
   `main`.
2. Enable **Require status checks to pass before merging**.
3. Add **`ci-gate`** (from the CI workflow) as a required check.
4. Optionally require branches to be up to date before merging. If a merge
   queue is enabled, keep `ci-gate` required; `ci.yml` already runs on
   `merge_group`. A merge queue adds a second heavy code lane (~35–40 minutes
   with the WP-1.9 lanes) for each queued PR, so re-evaluate the 3,400-minute
   budget before enabling one.
5. Save the rule.

Until that setting exists, `ci-gate` is advisory: reviewers can see it, but
GitHub will not block a merge when it is missing or red. The repository owner
should treat enabling it as part of adopting this workflow set. If branch
protection cannot be changed immediately, review `ci-gate` manually on every
PR in the meantime.

## Runner pin: `ubuntu-24.04`

Every job runs on GitHub's explicit `ubuntu-24.04` image, never a floating
`latest` label. This is both a reproducibility choice and a binary
compatibility requirement:

- Ubuntu 24.04 ships **glibc 2.39**. A release binary built there only requires
  symbols up to 2.39.
- Ubuntu 26.04 ships **glibc 2.43**. Building the release on that image could
  link the binary against 2.43 symbols.
- The release runtime image, digest-pinned `debian:13.8-slim`, ships
  **glibc 2.41**. The project's release binaries are expected to run on that
  image and on glibc 2.39-or-newer hosts.
- A binary linked against 2.43 would fail to start on the 2.41 release image
  (and would break artifact E2E before the container image could be published),
  even though the build itself would be green.

Pinning 24.04 keeps the native x86_64 build at the 2.39 ABI and prevents a
silent runner-image rollover from raising the release ABI. The aarch64 and
armv7 builds use `cross`, whose target glibc comes from the pinned cross
container rather than the runner, but those jobs still use the same explicit
runner image for consistency. When 26.04 is adopted, the release runtime image
and the supported glibc floor must be raised together and the artifact E2E
must be updated in the same change.

## Release pipeline

Release runs only from a tag push. A tag must match the workspace version in
`Cargo.toml` (`v2.0.0` or a prerelease of it such as `v2.0.0-rc.2`); a mismatch
stops the workflow before any asset is built. The order is deliberate:

1. **`verify-tag`** — checks the tag against the workspace version.
2. **`release-gate`** — checks that the tagged commit is an ancestor of the
   required branch (`main` for 2.0, `release/1.9.x` for 1.9.x) and that the
   commit has green `ci-gate` and `cargo-deny` check runs. It calls
   `scripts/verify-release-gate.sh`; a missing or red required check stops the
   workflow before any asset is built.
3. **`build-binaries`** — builds `x86_64-unknown-linux-gnu`,
   `aarch64-unknown-linux-gnu`, and `armv7-unknown-linux-gnueabihf` with the
   `embed-ui,ha,mimalloc` features, runs `shellcheck` on the installer, packages
   each archive with `LICENSE`, `README.md`, `config.example.toml`, the
   systemd unit, and `contrib/install.sh`, and records per-archive SHA-256
   checksums.
4. **`sbom-and-release`** — downloads the archives, produces a unified
   `SHA256SUMS`, generates an SPDX SBOM with `cargo-sbom`, signs every archive
   with cosign keyless signing, and uploads everything to a **draft** GitHub
   release. Tags containing `-` are marked as prereleases.
5. **`artifact-e2e`** — re-downloads the staged draft (drafts require a token
   with write access) and verifies all three architectures: per-archive
   `.sha256`, the unified `SHA256SUMS` line, the cosign signature identity, and
   execution of `--version` and `check-config` on the shipped configuration.
6. **`docker-build-push`** — builds and pushes the multi-arch image, then
   verifies the digest, every generated tag, the required platforms, and the
   SLSA provenance and SPDX SBOM attestations. It scans each promised platform
   (`linux/amd64`, `linux/arm64`, `linux/arm/v7`) with the digest-pinned Trivy
   image and fails on a fixed HIGH/CRITICAL finding. A final smoke test starts
   the attested digest (`${IMAGE}@${DIGEST}`, never a tag or rebuild), requires
   a local rewrite to answer and the image healthcheck to turn healthy, then
   runs `--version` and `check-config`. A second container from the same digest
   enables the admin web UI and proves the 2.0 surface: `/api/v2/status` returns
   its real auth response (200 or 401, never 404), `/api/v1/status` is 404,
   `/health` is `200 {"status":"ok"}`, and a read-only
   `sito db migrate --dry-run` on the fresh data dir reports
   `already at schema version 2`. The DNS/health assertions are not weakened;
   `scripts/test-release-workflow.sh` pins both the digest pin and every new
   assertion.
7. **`publish-release`** — flips the staged draft to published only after
   `artifact-e2e` and `docker-build-push` are green. Stable tags also move
   `latest`; prereleases stay prereleases and never move `latest`.

The `release-gate` step prefers `gh api --paginate --slurp` and falls back to
plain `--paginate` only when the installed `gh` does not know `--slurp`; auth,
network and API errors are fatal. Both pagination shapes are pinned by
`bash scripts/test-verify-release-gate.sh`. Prerelease tags such as
`v2.0.0-rc.2` leave `latest` on the then-current stable release; the final
`v2.0.0` tag moved `latest` to 2.0.0 (image digest `sha256:7521...`).
[`docs/release-verification.md`](release-verification.md) is the gate checklist
and records the required evidence for every row.

The GitHub release is not public until `publish-release` runs. A failure in
`artifact-e2e` or `docker-build-push` leaves a recoverable draft instead of
published assets without an image. The image is published only after the tag
gate, the signed assets, the SBOM, and artifact E2E have all passed.

### Release image: prebuilt binaries and `debian:13.8-slim`

`Dockerfile.release` does not compile Rust. It copies the already-built
release binary for the target architecture from a named build context:

```text
binaries=./prebuilt  ->  /${TARGETARCH}/sito  ->  /usr/bin/sito
```

`release.yml` extracts `sito-<tag>-<triple>.tar.gz` for each target into
`prebuilt/{amd64,arm64,arm}/sito` before Buildx runs. The Rust binaries are not
compiled under emulation. The Debian runtime stage does run `apt-get upgrade`,
so the arm64 and armv7 stages use QEMU (`docker/setup-qemu-action`) during the
image build.

The runtime base is the pinned digest of `debian:13.8-slim` with current
security upgrades (2.0.1 moved off distroless because its pinned tag still
carried fixed HIGH OpenSSL CVEs). It provides glibc 2.41 (enough for the
2.39-built binaries), runs as uid/gid 65532, and keeps the same entrypoint,
healthcheck, exposed ports, and `/var/lib/sito` volume as the development
image. It includes a shell and is larger than the previous distroless base.
The same digest is pinned in
`artifact-e2e.yml` as `RUNTIME_IMAGE`, where the x86_64 archive runs natively
and the aarch64 and armv7 archives run under QEMU. That proves each packaged
binary runs in exactly the runtime the published image uses. QEMU is used both
for the ARM archives in artifact E2E and for the ARM runtime-base upgrade in
the image build.

The development `Dockerfile` remains a from-source build and is what
`container.yml` smoke-tests. The release image and the release archives contain
the same binaries, so image and tarball behavior match. `container.yml` also
builds `Dockerfile.release` with stub binaries on container-path PRs and weekly
runs, so path-mapping or syntax errors in the release image are caught before a
tag exists.

A code or dependency change does **not** rebuild the development `Dockerfile`
on its PR; the weekly container run is the feedback loop for code-induced image
breakage. Run `container.yml` manually from the Actions tab when a change is
likely to affect the from-source build (new system dependency, feature flag, or
build-script change).

## Fuzzing is nightly/release, not a PR gate

The earlier cost-reduction rework removed the fuzz workspace and workflow
entirely, and audit 6 (P2-64) recorded that release notes and audit documents
still claimed a harness that did not exist. WP-1.9 restores the mechanism with
a deliberate split:

- **Pull request:** `ci.yml` → `fuzz-build` runs `cargo fuzz build` for
  `dns_wire`, `abp_parser`, `dnssec_response`, `ha_bundle` and `config_toml`
  on a pinned nightly toolchain. This catches manifest/target/API drift without
  spending fuzzing time.
- **Nightly:** `.github/workflows/fuzz.yml` runs every target for 600 s with its
  checked-in corpus and dictionary, a 10 s per-input timeout, and a 6-hour job
  ceiling. A crash/timeout fails the workflow and uploads `fuzz/artifacts/` and
  the corpus.
- **Release checklist:** dispatch `fuzz.yml` with `fuzz_seconds=17280` and
  `shards=5` on GitHub-hosted runners (five 4.8-hour shards per target, ≈24
  target-hours aggregate), then record the run URL, commit, target list,
  shard count and corpus size in `docs/release-verification.md`. The 24-hour
  clean run is a D14 release gate, not a flaky PR job.

`fuzz/README.md` documents the targets, input bounds, corpus seeds,
dictionaries, exact commands and the 24-hour checklist. Do not reintroduce a
hidden or untracked fuzz workflow; changes go through this file and the
`fuzz/**` path filter.

## Action pin policy

Every third-party action is pinned to a **full 40-character commit SHA** with a
version comment: normally `# vX.Y.Z`, or `# master <date>` for an action that
has no release tags, such as `dtolnay/rust-toolchain`. Mutable tags and branches
are not accepted. This protects the build from a tag being retargeted upstream
and makes every workflow change reviewable as an exact commit change.

| Action | Pin | Notes |
|---|---|---|
| `actions/checkout` | `v7.0.1` | All jobs. |
| `actions/upload-artifact` | `v7.0.2` | Release archives, benchmark estimates. |
| `actions/download-artifact` | `v8.0.2` | Release SBOM and image jobs. |
| `dorny/paths-filter` | `v4.0.3` | CI change classifier. |
| `dtolnay/rust-toolchain` | `# master 2026-10-16` | The action has no release tags; the toolchain is pinned separately to **1.99.1** (or **nightly-2026-11-04** for cargo-fuzz/udeps) via `with: toolchain`. No floating `stable` or nightly refs. |
| `Swatinem/rust-cache` | `v2.9.3` | Rust build cache, per-job/key scopes. |
| `taiki-e/install-action` | `v2.90.2` | Always passed an explicit `tool:` (`cross`, `cargo-sbom@0.10.0`, `cargo-fuzz@0.13.2`, `cargo-llvm-cov@0.9.1`, `cargo-machete@0.9.2`, `cargo-udeps@0.1.61`); this version no longer injects defaults. |
| `rhysd/actionlint` | `1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667` | Pinned Docker image, run via `docker run`; not installed by an action. |
| `EmbarkStudios/cargo-deny-action` | `v2.1.1` | Security lane. |
| `docker/setup-buildx-action` | `v4.4.1` | Container and release image builds. |
| `docker/build-push-action` | `v7.4.0` | Smoke build and release image publish. |
| `docker/login-action` | `v4.8.0` | GHCR login. |
| `docker/metadata-action` | `v6.2.0` | Release image tags and labels. |
| `docker/setup-qemu-action` | `v4.4.0` | Artifact E2E ARM execution only. |
| `sigstore/cosign-installer` | `v4.1.3` | Installs cosign **v2.6.5**; v3 changed the CLI flag surface. |
| `softprops/action-gh-release` | `v3.0.4` | Publishes the GitHub release. |

To update an action, change the SHA and the version comment in the same commit,
keep any required inputs explicit, and let the docs lane's `actionlint` validate
the workflow. Never replace a pin with a tag. Release-critical pins (cosign,
build-push, action-gh-release, download-artifact) deserve a full release
dry-run because a silent input change can break signing or attestations.

All workflows use least privilege: workflow-level `contents: read`, with only
the release jobs escalating to `contents: write`, `id-token: write`, or
`packages: write`. No workflow uses `pull_request_target`.

## Monthly runner-minute budget

The working budget is **3,400 GitHub-hosted runner-minutes per month**, with an
expected steady state of **2,800–3,200 minutes**. The increase over the previous
600-minute target is almost entirely the nightly fuzz workflow restored for
P2-64: five parallel targets at 600 s each plus the nightly toolchain build is
roughly 45–70 billed minutes per day. The PR-side rework still saves the
minutes it did before; it is not the source of the increase. 3,400 is the review
threshold: a month at or above it should be investigated. With a merge queue
enabled, each code PR also runs the heavy code lane in the merge group, adding
roughly 30–40 minutes per PR, so re-evaluate the budget before enabling one. It
is a planning target, not a GitHub-enforced limit.

Operating levers if the budget must stay lower:

- Reduce the nightly `fuzz_seconds` (the 24-hour release run remains manual).
- Run `fuzz.yml` weekly instead of nightly; keep the PR `fuzz-build`.
- Reduce the nightly bench frequency (the gate runs on GitHub-hosted
  `ubuntu-24.04`; it cannot be moved to a self-hosted host by design).
- Use `ci:full` only when needed; it is an exception path.

Approximate runner-minutes per run (sum of billed jobs; parallel jobs count separately; warm caches; cold caches are higher):

| Activity | Typical minutes |
|---|---|
| Docs-only PR (`changes` + `ci-gate` + docs `meta` + `cargo-deny`) | 2–4 |
| Code PR (`changes`, `clippy`, `test`, `build` ×3, `ha-matrix`, `ci-gate`) | 30–40 |
| Code PR extra lanes (`bench-build`, `fuzz-build`, `hygiene`) | 20–30 |
| OpenAPI-only PR | 2–3 |
| Contrib-only PR | 1–2 |
| Container PR (`compose` + `smoke` + `release-image` stub build) | 8–11 |
| Security-only PR (`cargo-deny`) | 1–2 |
| Weekly run (release tests, container, security, `release-image`) | 20–28 |
| Weekly root HA ownership lane (`ha-ownership.yml`, Sunday 06:00 UTC) | 5–10 |
| Nightly fuzz (five targets × 600 s + build) | 45–70 |
| Nightly bench (full Criterion suite + comparison) | 10–20 |
| Release run (prebuilt-image pipeline) | 25–35 |

The merged `test` lane is the largest PR job because it instruments the whole
suite; fusing coverage into it removes the second checkout, toolchain and
compile, but the instrumented run is still heavier than a plain `cargo test`.
`fuzz-build` and `bench-build` compile optimized/nightly trees. They run in
parallel, so the critical path grows by
roughly 10–15 minutes, not by the sum. A nightly run that also triggers the
scheduled fuzz and bench workflows adds roughly 55–90 minutes across both, but
only once per day and only on the default branch.

Standard GitHub-hosted runners are free for public repositories. This budget is
therefore a time, queue, and capacity target rather than an invoice; if the
repository becomes private or uses larger runners, confirm the rates in
Billing and treat the same numbers as billable minutes.

Dependency changes also match the code classifier, so a `Cargo.toml` or
`Cargo.lock` PR costs the code lane plus the security lane, not just the
security row.

Illustrative month using the midpoints of those ranges: ~10 code PRs (≈650),
~5 docs PRs (≈15), four weekly runs (≈96), four weekly root HA ownership runs
(≈30), two releases (≈60), a handful of container/security/openapi/contrib runs
(≈60), 30 nightly fuzz runs (≈1,725), and 30 nightly bench runs (≈450), for
**≈3,080 minutes**. The midpoint sits inside the 2,800–3,200 expected band.
These per-run figures are estimates from warm-cache runs, not invoice data.
Replace them with `scripts/ci_usage.py` output after the first full month.

The largest PR-side savings still come from the docs-only classifier (no Rust or
Docker), skipping heavy jobs on `main` pushes, and cancelling superseded PR
runs. The nightly fuzz restore is a deliberate safety investment; the levers
above control its cost. If a month reaches the 3,400-minute review threshold:

1. Measure the actual split with `scripts/ci_usage.py`.
2. Check whether `test` or `build` dominates; those are the expensive jobs.
3. Prefer consolidating PRs and letting concurrency cancel stale runs over
   removing safety lanes.
4. Use `ci:full` only when needed; it is an exception path, not the default.
5. Revisit the matrix or cache strategy deliberately, with a reviewed change.

### Measuring usage with `scripts/ci_usage.py`

The script is dependency-free: it uses only the Python standard library and
calls `gh api`. It reads workflow runs created in the requested window, fetches
their jobs, computes each job's execution time from `started_at` /
`completed_at`, rounds **each job up** to a full minute (minimum one minute for
a job that ran), and aggregates by workflow and by job name. Jobs without both
timestamps (queued, skipped, or still running) are reported as missing and
excluded from the totals.

Prerequisites: an authenticated `gh` CLI (`gh auth login`, or `GH_TOKEN` with
`actions:read` for private repositories).

```bash
# Last 30 days for the current repository (inferred from gh)
python3 scripts/ci_usage.py

# Explicit repository and relative window
python3 scripts/ci_usage.py --repo kubaeror/sito-dns --since 30d

# ISO start date (UTC midnight), or an ISO timestamp
python3 scripts/ci_usage.py --since 2026-10-01
python3 scripts/ci_usage.py --since 2026-10-01T00:00:00Z --json

# Machine-readable output for a dashboard or a monthly review
python3 scripts/ci_usage.py --repo kubaeror/sito-dns --since 30d --json > ci-usage.json
```

`--since` accepts `Nd` (days), `Nw` (weeks), `Nm` (30-day months), an ISO date,
or an ISO timestamp. The default is `30d`. The text report prints a
per-workflow table, a per-job table, and a total; `--json` emits the same data
as an object with `total_minutes`, `workflows`, and `jobs`, plus a `truncated`
flag that is true when the page cap was reached and the totals are partial.

The measurement covers job execution time, not queue latency, cache storage,
artifact storage, or per-OS billing multipliers (all jobs here run Linux, so
the multiplier is 1). It is an estimate intended for trend tracking and budget
checks, not an invoice. Run it monthly, keep the JSON alongside the budget
review, and investigate any workflow or job whose share moves unexpectedly.
