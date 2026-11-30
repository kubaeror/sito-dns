#!/usr/bin/env bash
# Regression test for the release feature-parity checker.
#
# The release archives and the container image must be built with the exact
# same optional features (`embed-ui,ha,mimalloc`). A drift here ships two
# different binaries under one version number, so the checker is tested with
# both a real-tree run and synthetic fixtures that drop, add and mistype a
# feature.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CHECKER="${ROOT}/scripts/check-release-features.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

failures=0
fail() {
    echo "not ok - $*" >&2
    failures=$((failures + 1))
}

expect_ok() {
    local label="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        echo "ok - ${label}"
    else
        fail "${label} (checker rejected a valid tree)"
    fi
}

expect_rejected() {
    local label="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        fail "${label} (checker accepted a drifted tree)"
    else
        echo "ok - ${label}"
    fi
}

# Fixture writer: three matrix entries with the given feature values plus a
# Dockerfile build line. Kept in the same shape as the real files so the
# checker is exercised against its real parser, not a shorthand.
write_fixture() {
    local dir="$1" docker_features="$2"
    shift 2
    mkdir -p "${dir}"
    local targets=(x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu armv7-unknown-linux-gnueabihf)
    {
        echo "jobs:"
        echo "  build-binaries:"
        echo "    strategy:"
        echo "      matrix:"
        echo "        include:"
        for target in "${targets[@]}"; do
            echo "          - target: ${target}"
            # A short fixture deliberately omits a feature line for the last
            # target so the checker's target/feature count guard is covered.
            if [ "$#" -gt 0 ]; then
                echo "            features: \"$1\""
                shift
            fi
        done
    } >"${dir}/release.yml"
    {
        echo "RUN cargo build --release --locked -p sito \\"
        echo "        --features \"${docker_features}\""
    } >"${dir}/Dockerfile"
}

[ -x "${CHECKER}" ] || fail "scripts/check-release-features.sh is missing or not executable"

if [ -x "${CHECKER}" ]; then
    # The real tree is the positive control.
    expect_ok "the release matrix and Dockerfile agree on embed-ui,ha,mimalloc" \
        bash "${CHECKER}"

    write_fixture "${TMP_DIR}/good" "embed-ui,ha,mimalloc" \
        "embed-ui,ha,mimalloc" "embed-ui,ha,mimalloc" "embed-ui,ha,mimalloc"
    expect_ok "fixture: an identical feature set is accepted" \
        env RELEASE_FILE="${TMP_DIR}/good/release.yml" DOCKERFILE="${TMP_DIR}/good/Dockerfile" bash "${CHECKER}"

    write_fixture "${TMP_DIR}/missing" "embed-ui,ha,mimalloc" \
        "embed-ui,ha,mimalloc" "embed-ui,mimalloc" "embed-ui,ha,mimalloc"
    expect_rejected "fixture: a matrix entry missing ha is rejected" \
        env RELEASE_FILE="${TMP_DIR}/missing/release.yml" DOCKERFILE="${TMP_DIR}/missing/Dockerfile" bash "${CHECKER}"

    write_fixture "${TMP_DIR}/extra" "embed-ui,ha,mimalloc" \
        "embed-ui,ha,mimalloc" "embed-ui,ha,mimalloc,test-hooks" "embed-ui,ha,mimalloc"
    expect_rejected "fixture: a matrix entry with an extra feature is rejected" \
        env RELEASE_FILE="${TMP_DIR}/extra/release.yml" DOCKERFILE="${TMP_DIR}/extra/Dockerfile" bash "${CHECKER}"

    write_fixture "${TMP_DIR}/docker" "embed-ui,ha" \
        "embed-ui,ha,mimalloc" "embed-ui,ha,mimalloc" "embed-ui,ha,mimalloc"
    expect_rejected "fixture: a Dockerfile missing mimalloc is rejected" \
        env RELEASE_FILE="${TMP_DIR}/docker/release.yml" DOCKERFILE="${TMP_DIR}/docker/Dockerfile" bash "${CHECKER}"

    # A never-built platform would otherwise silently weaken the parity claim.
    write_fixture "${TMP_DIR}/short" "embed-ui,ha,mimalloc" \
        "embed-ui,ha,mimalloc" "embed-ui,ha,mimalloc"
    expect_rejected "fixture: a matrix entry without a feature value is rejected" \
        env RELEASE_FILE="${TMP_DIR}/short/release.yml" DOCKERFILE="${TMP_DIR}/short/Dockerfile" bash "${CHECKER}"

    # Deleting a target and its feature line keeps the target/feature counts
    # equal; the checker must pin the promised target names as well.
    write_fixture "${TMP_DIR}/no-target" "embed-ui,ha,mimalloc" \
        "embed-ui,ha,mimalloc" "embed-ui,ha,mimalloc" "embed-ui,ha,mimalloc"
    sed -i '/- target: armv7-unknown-linux-gnueabihf/{N;d;}' "${TMP_DIR}/no-target/release.yml"
    expect_rejected "fixture: a deleted target and feature line is rejected" \
        env RELEASE_FILE="${TMP_DIR}/no-target/release.yml" DOCKERFILE="${TMP_DIR}/no-target/Dockerfile" bash "${CHECKER}"

    # Order must not matter: the checker compares sets, not strings.
    write_fixture "${TMP_DIR}/order" "mimalloc,ha,embed-ui" \
        "ha,mimalloc,embed-ui" "embed-ui,mimalloc,ha" "mimalloc,embed-ui,ha"
    expect_ok "fixture: feature order does not matter" \
        env RELEASE_FILE="${TMP_DIR}/order/release.yml" DOCKERFILE="${TMP_DIR}/order/Dockerfile" bash "${CHECKER}"
fi

if [ "${failures}" -ne 0 ]; then
    echo "${failures} release feature parity check(s) failed" >&2
    exit 1
fi
echo "release feature parity test OK"
