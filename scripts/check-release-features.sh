#!/usr/bin/env bash
# Asserts that every release build path uses the same optional feature set.
#
# The archives built by .github/workflows/release.yml and the container image
# built by the Dockerfile must both enable `embed-ui,ha,mimalloc`. Diverging
# feature sets make the image and the archives behave differently under the
# same version, so each matrix entry is compared as a set (order-insensitive)
# and a missing/extra feature fails the check.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
RELEASE="${RELEASE_FILE:-${ROOT}/.github/workflows/release.yml}"
DOCKERFILE="${DOCKERFILE:-${ROOT}/Dockerfile}"
EXPECTED_FEATURES="embed-ui,ha,mimalloc"
# The release matrix is a public promise: these exact targets ship archives.
EXPECTED_TARGETS=(x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu armv7-unknown-linux-gnueabihf)

failures=0
fail() {
    echo "FAIL: $*" >&2
    failures=$((failures + 1))
}

# Prints the comma-separated feature list as a sorted, one-per-line list so
# `comm` can compute a set difference. Feature order is not meaningful.
sorted_features() {
    printf '%s' "$1" | tr ',' '\n' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d' | LC_ALL=C sort
}

check_features() {
    local label="$1" value="$2"
    local expected actual missing extra
    expected="$(sorted_features "${EXPECTED_FEATURES}")"
    actual="$(sorted_features "${value}")"
    if [ "${actual}" = "${expected}" ]; then
        echo "ok - ${label} uses ${EXPECTED_FEATURES}"
        return
    fi
    missing="$(comm -23 <(printf '%s\n' "${expected}") <(printf '%s\n' "${actual}") | paste -sd, -)"
    extra="$(comm -13 <(printf '%s\n' "${expected}") <(printf '%s\n' "${actual}") | paste -sd, -)"
    fail "${label} uses '${value}' (missing: ${missing:-none}; extra: ${extra:-none})"
}

[ -f "${RELEASE}" ] || {
    echo "FAIL: release workflow not found: ${RELEASE}" >&2
    exit 1
}
[ -f "${DOCKERFILE}" ] || {
    echo "FAIL: Dockerfile not found: ${DOCKERFILE}" >&2
    exit 1
}

# Every matrix entry is a promised build target. A target without a feature
# line would silently fall back to default features, so the counts must match.
target_count="$(grep -cE '^[[:space:]]*- target:' "${RELEASE}" || true)"
feature_count="$(grep -cE '^[[:space:]]+features:[[:space:]]*"' "${RELEASE}" || true)"
if [ "${target_count}" -eq 0 ]; then
    fail "no release matrix targets found in ${RELEASE}"
elif [ "${target_count}" -ne "${feature_count}" ]; then
    fail "release matrix has ${target_count} target(s) but ${feature_count} feature line(s)"
else
    echo "ok - every release matrix target declares its features (${target_count})"
fi

# Pin the promised target names, not only the counts: deleting a target and
# its feature line together keeps the count check green but drops a platform.
mapfile -t release_targets < <(grep -E '^[[:space:]]*- target:' "${RELEASE}" | sed -E 's/^[[:space:]]*-[[:space:]]*target:[[:space:]]*([^[:space:]]+).*$/\1/')
expected_targets="$(printf '%s\n' "${EXPECTED_TARGETS[@]}" | LC_ALL=C sort)"
actual_targets="$(printf '%s\n' "${release_targets[@]}" | LC_ALL=C sort)"
if [ "${actual_targets}" = "${expected_targets}" ]; then
    echo "ok - release matrix builds exactly the promised targets (${EXPECTED_TARGETS[*]})"
else
    missing_targets="$(comm -23 <(printf '%s\n' "${expected_targets}") <(printf '%s\n' "${actual_targets}") | paste -sd, -)"
    extra_targets="$(comm -13 <(printf '%s\n' "${expected_targets}") <(printf '%s\n' "${actual_targets}") | paste -sd, -)"
    fail "release matrix targets drifted (missing: ${missing_targets:-none}; extra: ${extra_targets:-none})"
fi

index=0
while IFS= read -r value; do
    index=$((index + 1))
    check_features "release matrix entry ${index}" "${value}"
done < <(grep -E '^[[:space:]]+features:[[:space:]]*"' "${RELEASE}" | sed -E 's/^[^"]*"([^"]*)".*$/\1/')

# The image is built once for all three platforms, so exactly one build line
# must carry the feature set.
mapfile -t docker_features < <(grep -E -- '--features[[:space:]]+"' "${DOCKERFILE}" | sed -E 's/^[^"]*"([^"]*)".*$/\1/')
if [ "${#docker_features[@]}" -ne 1 ]; then
    fail "expected exactly one --features build line in ${DOCKERFILE}, found ${#docker_features[@]}"
else
    check_features "Dockerfile" "${docker_features[0]}"
fi

if [ "${failures}" -ne 0 ]; then
    echo "${failures} release feature parity check(s) failed" >&2
    exit 1
fi
echo "release feature parity OK (${EXPECTED_FEATURES})"
