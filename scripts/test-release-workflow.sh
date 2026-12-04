#!/usr/bin/env bash
# Static policy checks for the release workflow and installer safety
# properties that are enforced by CI wiring rather than unit tests.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
RELEASE="${ROOT}/.github/workflows/release.yml"
ARTIFACT_E2E="${ROOT}/.github/workflows/artifact-e2e.yml"
CI="${ROOT}/.github/workflows/ci.yml"
SECURITY="${ROOT}/.github/workflows/security.yml"
FUZZ="${ROOT}/.github/workflows/fuzz.yml"
BENCH="${ROOT}/.github/workflows/bench.yml"
INSTALLER="${ROOT}/contrib/install.sh"
GATE_SCRIPT="${ROOT}/scripts/verify-release-gate.sh"
RELEASE_DOC="${ROOT}/docs/release-verification.md"
CI_DOC="${ROOT}/docs/ci.md"

failures=0
expect_match() {
    local file="$1" pattern="$2" message="$3"
    if ! grep -Eq -- "${pattern}" "${file}"; then
        echo "not ok - ${message}" >&2
        failures=$((failures + 1))
    else
        echo "ok - ${message}"
    fi
}

expect_absent() {
    local file="$1" pattern="$2" message="$3"
    if grep -Eq -- "${pattern}" "${file}"; then
        echo "not ok - ${message}" >&2
        failures=$((failures + 1))
    else
        echo "ok - ${message}"
    fi
}

# Prints one top-level job body so a policy check cannot be satisfied by an
# unrelated job elsewhere in the same workflow.
job_section() {
    local job="$1" file="$2"
    awk -v header="  ${job}:" '
        $0 == header { in_job = 1; next }
        in_job && /^  [A-Za-z0-9_-]+:$/ { exit }
        in_job { print }
    ' "${file}"
}

expect_job_match() {
    local file="$1" job="$2" pattern="$3" message="$4"
    # No `grep -q`: under pipefail an early exit can SIGPIPE the producer and
    # turn a match into a false failure.
    if ! job_section "${job}" "${file}" | grep -E -- "${pattern}" >/dev/null; then
        echo "not ok - ${message}" >&2
        failures=$((failures + 1))
    else
        echo "ok - ${message}"
    fi
}

expect_job_absent() {
    local file="$1" job="$2" pattern="$3" message="$4"
    if job_section "${job}" "${file}" | grep -E -- "${pattern}" >/dev/null; then
        echo "not ok - ${message}" >&2
        failures=$((failures + 1))
    else
        echo "ok - ${message}"
    fi
}

# Counts occurrences across every workflow so a duplicated step cannot hide in
# another lane.
expect_workflow_count() {
    local pattern="$1" expected="$2" message="$3"
    local count
    count="$(grep -RhE -- "${pattern}" "${ROOT}"/.github/workflows/*.yml | wc -l | tr -d '[:space:]')"
    if [ "${count}" != "${expected}" ]; then
        echo "not ok - ${message} (expected ${expected}, found ${count})" >&2
        failures=$((failures + 1))
    else
        echo "ok - ${message}"
    fi
}

# Prints one `- name:` step body so a policy check cannot be satisfied by a
# different step in the same job. Steps in this workflow are indented six
# spaces and the body runs until the next step starts.
step_section() {
    local step="$1" file="$2"
    awk -v header="      - name: ${step}" '
        $0 == header { in_step = 1; next }
        in_step && /^      - name: / { exit }
        in_step { print }
    ' "${file}"
}

expect_step_match() {
    local file="$1" step="$2" pattern="$3" message="$4"
    if ! step_section "${step}" "${file}" | grep -E -- "${pattern}" >/dev/null; then
        echo "not ok - ${message}" >&2
        failures=$((failures + 1))
    else
        echo "ok - ${message}"
    fi
}

expect_step_absent() {
    local file="$1" step="$2" pattern="$3" message="$4"
    if step_section "${step}" "${file}" | grep -E -- "${pattern}" >/dev/null; then
        echo "not ok - ${message}" >&2
        failures=$((failures + 1))
    else
        echo "ok - ${message}"
    fi
}

expect_match "${RELEASE}" '^  release-gate:' "release workflow has a release-gate job"
expect_job_match "${RELEASE}" "release-gate" 'scripts/verify-release-gate\.sh' "release-gate job invokes the gate script"
expect_job_match "${RELEASE}" "release-gate" 'checks: read' "release-gate job can read check runs"
expect_job_match "${RELEASE}" "release-gate" 'statuses: read' "release-gate job can read legacy statuses"
expect_job_absent "${RELEASE}" "release-gate" 'continue-on-error' "release-gate cannot continue on error"
# The gate script is the single definition of the required check set. Assert
# the set here so a silent widening/narrowing is caught without re-testing the
# E6 pagination behavior (that lives in test-verify-release-gate.sh).
expect_match "${GATE_SCRIPT}" 'required = \("ci-gate", "cargo-deny"\)' "the release gate requires exactly ci-gate and cargo-deny"
expect_match "${GATE_SCRIPT}" 'git merge-base --is-ancestor' "the release gate enforces branch ancestry"
expect_match "${RELEASE}" 'needs: \[verify-tag, release-gate\]' "build job depends on the release gate"
expect_absent "${RELEASE}" 'test-hooks' "release workflow never enables test hooks"
expect_absent "${RELEASE}" '--all-features' "release workflow never builds with all features"
expect_absent "${ROOT}/Dockerfile" 'test-hooks' "release image never enables test hooks"
expect_absent "${ROOT}/Dockerfile" '--all-features' "release image never builds with all features"
expect_match "${RELEASE}" 'needs: \[verify-tag, release-gate, build-binaries\]' "publish job depends on the release gate"
expect_match "${RELEASE}" 'needs: \[verify-tag, release-gate, build-binaries, sbom-and-release, artifact-e2e\]' "image job depends on the release gate"

# The release is staged as a draft and published only after both consumers
# succeed, so an E2E or image failure cannot leave published assets behind.
expect_job_match "${RELEASE}" "sbom-and-release" 'draft: true' "release assets are staged as a draft"
expect_job_match "${RELEASE}" "sbom-and-release" 'Stage GitHub Release \(draft\)' "release staging step is explicit"
expect_job_absent "${RELEASE}" "sbom-and-release" 'draft: false' "release staging never publishes immediately"
expect_job_match "${RELEASE}" "sbom-and-release" "make_latest: 'false'" "draft staging does not move latest"
expect_match "${RELEASE}" '^  publish-release:' "release workflow has a publish-release job"
expect_job_match "${RELEASE}" "publish-release" 'needs: \[sbom-and-release, artifact-e2e, docker-build-push\]' "publish job waits for artifacts and image"
expect_job_match "${RELEASE}" "publish-release" 'gh release edit' "publish job edits the staged release"
expect_job_match "${RELEASE}" "publish-release" '\-\-draft=false' "publish job flips the draft"
expect_job_match "${RELEASE}" "publish-release" 'contents: write' "publish job can publish the release"
expect_job_absent "${RELEASE}" "publish-release" 'continue-on-error' "release publication cannot continue on error"
expect_job_match "${RELEASE}" "artifact-e2e" '^      contents: write$' "artifact E2E can read the staged draft"
expect_match "${ARTIFACT_E2E}" '^  contents: write' "artifact E2E workflow requests draft access"
expect_match "${ARTIFACT_E2E}" 'could not remove.*cannot overwrite digest' "image removal failure is reported"

expect_job_match "${RELEASE}" "docker-build-push" 'aquasec/trivy:[0-9.]+@sha256:[0-9a-f]{64}' "image scanner is pinned by digest"
expect_job_match "${RELEASE}" "docker-build-push" 'severity HIGH,CRITICAL' "image scan gates on HIGH/CRITICAL"
expect_job_match "${RELEASE}" "docker-build-push" 'exit-code 1' "image scan fails the release"
expect_job_match "${RELEASE}" "docker-build-push" 'cosign sign --yes' "image digest is signed with cosign"
expect_job_match "${RELEASE}" "docker-build-push" 'cosign verify' "image signature is verified"
expect_job_match "${RELEASE}" "docker-build-push" 'provenance: true' "image provenance is retained"
expect_job_match "${RELEASE}" "docker-build-push" 'sbom: true' "image SBOM attestation is retained"
expect_job_match "${RELEASE}" "docker-build-push" 'id-token: write' "image signing can use GitHub OIDC"
expect_job_absent "${RELEASE}" "docker-build-push" 'continue-on-error' "image scanning/signing cannot continue on error"

# The vulnerability gate must cover every platform the image index promises.
SCAN_STEP="Scan the published image for vulnerabilities"
expect_step_match "${RELEASE}" "${SCAN_STEP}" 'linux/amd64' "image scan covers linux/amd64"
expect_step_match "${RELEASE}" "${SCAN_STEP}" 'linux/arm64' "image scan covers linux/arm64"
expect_step_match "${RELEASE}" "${SCAN_STEP}" 'linux/arm/v7' "image scan covers linux/arm/v7"
expect_step_match "${RELEASE}" "${SCAN_STEP}" 'platforms=\(linux/amd64 linux/arm64 linux/arm/v7\)' "image scan lists the three promised platforms in one set"
expect_step_match "${RELEASE}" "${SCAN_STEP}" 'for platform in "\$\{platforms\[@\]\}"; do' "image scan loops over every platform"
expect_step_match "${RELEASE}" "${SCAN_STEP}" '--platform "\$\{platform\}"' "image scan passes the loop platform to Trivy"
# A hardcoded single platform would silently restore the amd64-only gate.
expect_step_absent "${RELEASE}" "${SCAN_STEP}" '--platform linux/amd64' "image scan does not hardcode linux/amd64 as the only platform"
expect_step_match "${RELEASE}" "${SCAN_STEP}" 'severity HIGH,CRITICAL' "per-platform scan keeps the HIGH/CRITICAL gate"
expect_step_match "${RELEASE}" "${SCAN_STEP}" 'ignore-unfixed' "per-platform scan still ignores unfixed findings"
expect_step_match "${RELEASE}" "${SCAN_STEP}" 'exit-code 1' "per-platform scan fails the release"
expect_step_match "${RELEASE}" "${SCAN_STEP}" '\$\{HOME\}/\.docker:/root/\.docker:ro' "per-platform scan keeps the read-only Docker config mount"
expect_step_match "${RELEASE}" "${SCAN_STEP}" '"\$\{IMAGE\}@\$\{DIGEST\}"' "per-platform scan pulls the pushed digest"
expect_step_absent "${RELEASE}" "${SCAN_STEP}" ':latest' "per-platform scan never scans a mutable latest tag"
expect_step_absent "${RELEASE}" "${SCAN_STEP}" 'continue-on-error' "per-platform scan cannot continue on error"
expect_step_absent "${RELEASE}" "${SCAN_STEP}" 'deferred' "per-platform scan is no longer deferred"

# The release smoke must exercise the exact attested digest (no tag drift, no
# rebuild) and keep the live DNS/health gates while also proving the 2.0 API
# surface and the fresh-install schema version.
SMOKE_STEP="Smoke-test the published image"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'image="\$\{IMAGE\}@\$\{DIGEST\}"' "release smoke pins the attested digest"
expect_step_absent "${RELEASE}" "${SMOKE_STEP}" '\$\{IMAGE\}:' "release smoke never runs a mutable tag"
expect_step_absent "${RELEASE}" "${SMOKE_STEP}" 'docker (build|buildx build)' "release smoke never rebuilds the image"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'trap cleanup EXIT' "release smoke cleans up containers and temp dirs"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'docker volume create "\$\{data_volume\}"' "release smoke uses an image-owned data volume"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'docker volume create "\$\{api_data_volume\}"' "release smoke gives the API container its own data volume"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" '\$\{data_volume\}:/var/lib/sito' "release smoke mounts the DNS data volume at the image path"
# The API volume must be mounted by all three containers: reset-admin, the
# long-running server, and the schema check. A single remaining occurrence
# means one of those was silently dropped.
api_volume_mounts="$(step_section "${SMOKE_STEP}" "${RELEASE}" | grep -c '\${api_data_volume}:/var/lib/sito' || true)"
if [ "${api_volume_mounts}" -lt 3 ]; then
    echo "not ok - release smoke mounts the API data volume in all three containers (found ${api_volume_mounts})" >&2
    failures=$((failures + 1))
else
    echo "ok - release smoke mounts the API data volume in all three containers"
fi
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'docker volume rm -f "\$\{data_volume\}" "\$\{api_data_volume\}"' "release smoke removes both data volumes"
expect_step_absent "${RELEASE}" "${SMOKE_STEP}" '\$\{tmp\}/data:/var/lib/sito' "release smoke never bind-mounts a runner-owned data dir"
expect_step_absent "${RELEASE}" "${SMOKE_STEP}" '\$\{api_tmp\}/data:/var/lib/sito' "release smoke never bind-mounts a runner-owned API data dir"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'expected_version="sito \$\{GITHUB_REF_NAME#v\}"' "release smoke derives the expected version from the tag"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" '\[ "\$\{version_out\}" = "\$\{expected_version\}" \]' "release smoke asserts the image --version output"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" '\[ "\$\{shipped_version\}" = "\$\{expected_version\}" \]' "release smoke asserts the shipped-entrypoint --version output"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'check-config' "release smoke keeps the config check"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'smoke\.test' "release smoke keeps the live DNS rewrite"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'reset-admin' "release smoke creates a real admin account"
# Both the DNS-only and the web-enabled config need the local `localhost`
# rewrite: the image healthcheck resolves `localhost.` and must not depend on
# an upstream answer.
localhost_rewrites="$(step_section "${SMOKE_STEP}" "${RELEASE}" | grep -c 'domain = "localhost"' || true)"
if [ "${localhost_rewrites}" -lt 2 ]; then
    echo "not ok - release smoke needs a local localhost rewrite in both containers (found ${localhost_rewrites})" >&2
    failures=$((failures + 1))
else
    echo "ok - release smoke keeps the healthcheck rewrite local in both containers"
fi
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'http://127\.0\.0\.1:18080/api/v2/status' "release smoke probes the mounted API v2 status"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'case "\$\{v2_status\}" in' "release smoke classifies the API v2 status"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" '200\|401\) ;;' "release smoke accepts only 200 or 401 from API v2"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'expected 200 or 401' "release smoke documents the API v2 acceptance set"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'http://127\.0\.0\.1:18080/api/v1/status' "release smoke probes the removed API v1 status"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" '\[ "\$\{v1_status\}" = "404" \]' "release smoke requires API v1 to be exactly 404"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" '\[ "\$\{api_health\}" = "200" \] && break' "release smoke waits for /health HTTP 200"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" '\[ "\$\{api_health\}" = "200" \] \|\|' "release smoke requires /health HTTP 200"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'grep -Eq ."status".*"ok"' "release smoke requires /health status: ok"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'api_health_status="\$\(docker inspect' "release smoke reads the image health status"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'for _ in \$\(seq 1 90\); do' "release smoke waits for the web-enabled healthcheck"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" '\[ "\$\{api_health_status\}" = "unhealthy" \]' "release smoke fails fast on an unhealthy web-enabled container"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" '\[ "\$\{api_health_status\}" = "healthy" \] \|\|' "release smoke requires a healthy web-enabled healthcheck"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'db migrate --config /etc/sito/config\.toml --dry-run' "release smoke inspects the fresh stats schema read-only"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'if ! schema_out="\$\(docker run' "release smoke captures a failed schema inspection"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'already at schema version 2' "release smoke requires schema v2"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" '/api/v1/status=\$\{v1_status\}' "release smoke reports the observed API v1 status"
expect_step_match "${RELEASE}" "${SMOKE_STEP}" 'healthcheck: \$\{api_health_status\}' "release smoke reports the web-enabled healthcheck"

expect_match "${CI}" 'branches: \[main, release/1\.9\.x\]' "CI runs on the release branch"
expect_match "${SECURITY}" 'branches: \[main, release/1\.9\.x\]' "security runs on the release branch"
expect_match "${CI}" 'bash contrib/tests/test-installer\.sh' "CI runs the installer E2E"
expect_job_match "${RELEASE}" "build-binaries" 'cp contrib/install\.sh "\$\{ARCHIVE_DIR\}/contrib/"' "release archive ships contrib/install.sh"
expect_job_match "${RELEASE}" "build-binaries" 'cp contrib/systemd/sito\.service' "release archive ships contrib/systemd/sito.service"
expect_match "${ARTIFACT_E2E}" 'contrib/install\.sh' "artifact E2E checks the archived installer"
expect_match "${ARTIFACT_E2E}" 'contrib/systemd/sito\.service' "artifact E2E checks the archived systemd unit"
expect_match "${CI}" "needs.changes.outputs.workflows == 'true'" "contrib job runs when workflows change"

# WP-1.9: the long fuzz/benchmark runs stay out of PR CI, but their structural
# gates and the aggregate check must exist.
# WP6/Task 16: formatting shares the clippy lane, the compose/systemd static
# checks have one owner, and the documentation checkers moved out of `test`.
expect_absent "${CI}" '^  fmt:' "the fmt job is merged into clippy"
expect_job_match "${CI}" "clippy" 'cargo fmt --all --check' "clippy also checks formatting"
expect_job_match "${CI}" "clippy" 'cargo clippy --workspace --all-targets --all-features --locked' "clippy still lints every target"
expect_match "${CI}" '^  defaults:' "CI has one compose/systemd defaults job"
expect_job_match "${CI}" "defaults" 'bash scripts/test-compose-defaults\.sh' "defaults job owns the compose defaults check"
expect_job_match "${CI}" "defaults" 'bash scripts/test-systemd-hardening\.sh' "defaults job owns the systemd hardening check"
expect_job_absent "${CI}" "contrib" 'bash scripts/test-compose-defaults\.sh' "contrib does not duplicate the compose defaults check"
expect_job_absent "${CI}" "contrib" 'bash scripts/test-systemd-hardening\.sh' "contrib does not duplicate the systemd hardening check"
expect_workflow_count 'bash scripts/test-compose-defaults\.sh' 1 "compose defaults run once across workflows"
expect_workflow_count 'bash scripts/test-systemd-hardening\.sh' 1 "systemd hardening runs once across workflows"
expect_job_absent "${CI}" "test" 'check_config_reference\.py' "the test lane does not duplicate the config-reference checker"
expect_job_absent "${CI}" "test" 'check_migration_guide\.py' "the test lane does not duplicate the migration-guide checker"
expect_job_absent "${CI}" "test" 'check_markdown_links\.py' "the test lane does not duplicate the Markdown link checker"
expect_job_match "${CI}" "docs-check" "needs.changes.outputs.code == 'true'" "docs-check runs once for code changes"
expect_match "${CI}" '^  bench-build:' "CI has a benchmark compile job"
expect_match "${CI}" '^  fuzz-build:' "CI has a fuzz target build job"
expect_match "${CI}" '^  hygiene:' "CI has a machete/udeps job"
expect_absent "${CI}" '^  coverage:' "the coverage job is merged into test"
expect_job_match "${CI}" "test" 'cargo llvm-cov --workspace --all-features --locked' "test measures coverage"
# Pin the whole coverage wiring, not just the command: a renamed or unpinned
# installer, a dropped toolchain component, or a hardcoded lower floor must
# fail this policy test.
expect_job_match "${CI}" "test" 'components: llvm-tools-preview' "test installs the coverage toolchain components"
expect_step_match "${CI}" "Install cargo-llvm-cov" 'uses: taiki-e/install-action@3a3daafd3b7f23b8f65d9f5ba2db203fb59b79e2' "test pins the cargo-llvm-cov installer action"
expect_step_match "${CI}" "Install cargo-llvm-cov" 'tool: cargo-llvm-cov@0\.9\.1' "test pins cargo-llvm-cov 0.9.1"
expect_job_match "${CI}" "test" 'MIN_LINE_COVERAGE: \$\{\{ vars\.MIN_LINE_COVERAGE \|\| '\''85'\'' \}\}' "test wires the floor to the repository variable with an 85 default"
expect_step_match "${CI}" "Run tests with coverage" '--fail-under-lines "\$\{MIN_LINE_COVERAGE\}"' "test enforces the floor from MIN_LINE_COVERAGE"
expect_step_match "${CI}" "Run doctests" 'cargo test --workspace --all-features --locked --doc' "test still runs doctests"
expect_step_match "${CI}" "Generate the LCOV report" '^        if: always\(\)$' "the LCOV report runs even when tests fail"
expect_step_match "${CI}" "Generate the LCOV report" 'cargo llvm-cov report --lcov --output-path target/lcov\.info' "the LCOV report is written to target/lcov.info"
expect_step_match "${CI}" "Upload coverage report" '^        if: always\(\)$' "the coverage upload runs even when tests fail"
expect_step_match "${CI}" "Upload coverage report" 'name: coverage-\$\{\{ github\.run_id \}\}' "the artifact keeps the coverage-<run_id> name"
expect_step_match "${CI}" "Upload coverage report" 'target/lcov\.info' "the artifact includes the LCOV report"
expect_step_match "${CI}" "Upload coverage report" 'target/llvm-cov-summary\.txt' "the artifact includes the coverage summary"
expect_step_match "${CI}" "Upload coverage report" 'if-no-files-found: warn' "a missing coverage artifact does not fail the job"
expect_match "${CI}" '^  ha-matrix:' "CI has a no-HA/HA feature matrix job"
expect_job_match "${CI}" "ha-matrix" 'cargo tree -p sito -p sito-api -p sito-test --no-default-features' "the HA matrix asserts the default workspace crates are HA-free"
expect_match "${CI}" 'needs: \[changes, clippy, test, build, openapi, contrib, docs-check, container-check, security-check, bench-build, fuzz-build, hygiene, ha-matrix, defaults\]' "ci-gate requires the merged jobs"
# Every gate name still exists as a job after the dedup; `ci-gate` remains the
# single required check.
for gate in changes clippy test build openapi contrib docs-check container-check \
    security-check bench-build fuzz-build hygiene ha-matrix defaults ci-gate; do
    expect_match "${CI}" "^  ${gate}:" "required job ${gate} still exists"
done
expect_match "${CI}" 'cargo bench --workspace --all-features --locked --no-run' "CI compiles the benches"
expect_absent "${FUZZ}" 'pull_request' "fuzzing is not a pull-request trigger"
expect_absent "${BENCH}" 'pull_request' "the thresholded benchmark gate is not a pull-request trigger"
expect_match "${FUZZ}" 'fuzz_seconds' "the fuzz workflow accepts a manual duration"
expect_match "${FUZZ}" 'shards' "the fuzz workflow supports GitHub-hosted shards"
expect_match "${FUZZ}" '17280' "the fuzz workflow caps each shard below the 6-hour GitHub-hosted limit"
expect_match "${BENCH}" 'scripts/check-bench-regression\.py' "the bench workflow runs the regression gate"
expect_match "${BENCH}" 'BENCH_TOLERANCE' "the bench tolerance is configurable"
expect_match "${BENCH}" 'ubuntu-24\.04' "the bench workflow uses GitHub-hosted runners"
expect_match "${BENCH}" 'update_baseline' "the bench workflow can regenerate the baseline on GitHub"

expect_match "${INSTALLER}" 'SITO_REQUIRE_SIGNATURE:-1' "release signatures are required by default"
expect_match "${INSTALLER}" 'must be 0 or 1' "signature policy values are validated"
expect_match "${INSTALLER}" 'install_binary_atomic "\$\{TMP_DIR\}/sito"' "release binary uses the atomic installer"
expect_match "${INSTALLER}" 'install_binary_atomic "target/release/sito"' "local binary uses the atomic installer"
expect_absent "${INSTALLER}" '^[[:space:]]*cp[[:space:]].*"\$\{INSTALL_BIN\}"[[:space:]]*$' "installer never copies over the live binary"

# Every third-party action must be pinned to a full commit SHA. Local reusable
# workflows (`uses: ./...`) are exempt.
unpinned="$(grep -hE '^[[:space:]]*(-[[:space:]]*)?uses:' "${ROOT}"/.github/workflows/*.yml |
    grep -v 'uses: \./' |
    grep -vE '@[0-9a-f]{40}([[:space:]]|$)' || true)"
if [ -n "${unpinned}" ]; then
    echo "not ok - unpinned action reference(s):" >&2
    printf '%s\n' "${unpinned}" | sed 's/^/    /' >&2
    failures=$((failures + 1))
else
    echo "ok - every third-party action is SHA-pinned"
fi

# The release checklist is the 2.0 gate record. Pin the table itself rather
# than strings that also appear in the detail sections below it: removing a
# gate row must fail even when the same command is still documented elsewhere
# on the page. Detailed E4/E5/E6 internals stay in their own policy tests.
expect_match "${RELEASE_DOC}" '^## 2\.0 release gate checklist$' "the release checklist is explicitly titled for 2.0"
expect_match "${RELEASE_DOC}" '^\| # \| Gate \| Workflow / command \| Required evidence \| Pass condition \| Stage \(owner\) \|$' "the checklist table header names every required column"
expect_match "${RELEASE_DOC}" '^\| --- \| --- \| --- \| --- \| --- \| --- \|$' "the checklist table has the six-column separator"
expect_match "${RELEASE_DOC}" '^\| 1 \| Tag matches the workspace version \| .*verify-tag' "checklist row 1 pins the tag/version gate"
expect_match "${RELEASE_DOC}" '^\| 2 \| Release branch and checks \| .*verify-release-gate\.sh' "checklist row 2 pins the release-gate check"
expect_match "${RELEASE_DOC}" '^\| 3 \| All-features and default test suites \| .*cargo test --workspace --all-features --locked' "checklist row 3 pins the all-features test suite"
expect_match "${RELEASE_DOC}" '^\| 4 \| Dependency policy after W0-DEPS \| .*cargo-deny' "checklist row 4 pins the cargo-deny policy gate"
expect_match "${RELEASE_DOC}" '^\| 5 \| Docs truth \| .*check_test_matrix\.py' "checklist row 5 pins the docs-truth test-matrix check"
expect_match "${RELEASE_DOC}" '^\| 6 \| Installer E2E \| .*test-installer\.sh' "checklist row 6 pins the installer E2E"
expect_match "${RELEASE_DOC}" '^\| 7 \| 1\.9\.5 .*migration and rollback \| .*test-migration-1\.9\.5\.sh' "checklist row 7 pins the migration and rollback E2E"
expect_match "${RELEASE_DOC}" '^\| 8 \| Docker upgrade E2E \| .*test-docker-upgrade\.sh' "checklist row 8 pins the Docker upgrade E2E"
expect_match "${RELEASE_DOC}" '^\| 9 \| Per-architecture image scan \(E4\) \| .*Scan the published image for vulnerabilities' "checklist row 9 pins the per-architecture image scan"
expect_match "${RELEASE_DOC}" '^\| 10 \| Image signature and attestations \| .*cosign' "checklist row 10 pins the image signature/attestation gate"
expect_match "${RELEASE_DOC}" '^\| 11 \| Root-gated HA ownership \(E5\) \| .*ha-ownership\.yml' "checklist row 11 pins the root-gated HA lane"
expect_match "${RELEASE_DOC}" '^\| 12 \| 24-hour fuzz \| .*fuzz_seconds=17280' "checklist row 12 pins the 24-hour fuzz campaign"
expect_match "${RELEASE_DOC}" '^\| 13 \| Thresholded benchmark \| .*bench\.yml' "checklist row 13 pins the thresholded benchmark gate"
expect_match "${RELEASE_DOC}" '^\| 14 \| Live image smoke: DNS, health, API v2 and schema v2 \| .*Smoke-test the published image' "checklist row 14 pins the live image smoke"
expect_match "${RELEASE_DOC}" '^\| 14 \| .*API v2 is mounted.*API v1 is 404.*fresh data dir is schema v2' "checklist row 14 requires API v2, API v1 absence and schema v2"
expect_match "${RELEASE_DOC}" '^\| 15 \| Security review \| .*phase3-security-review\.md' "checklist row 15 pins the security review"
expect_match "${RELEASE_DOC}" '^\| 16 \| `latest` pointer \| At the time of that historical tree `latest` was still `v1\.9\.5`' "checklist row 16 pins the pre-final latest rule"
expect_match "${CI_DOC}" 'check_test_matrix\.py' "docs/ci.md documents the test-matrix docs check"
expect_match "${CI_DOC}" 'scans each promised platform' "docs/ci.md documents the per-architecture image scan"

# The fuzz matrix shape, job timeout headroom and documented 24h recipe are
# checked by the fuzz-specific policy test.
python3 "${ROOT}/scripts/test-fuzz-workflow.py"

# The archives and the image must use the same optional feature set. The
# checker is tested separately (with negative fixtures) by
# scripts/test-release-features.sh.
if ! bash "${ROOT}/scripts/check-release-features.sh"; then
    failures=$((failures + 1))
fi

if [ "${failures}" -ne 0 ]; then
    echo "${failures} release workflow check(s) failed" >&2
    exit 1
fi
echo "release workflow policy OK"
