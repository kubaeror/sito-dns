#!/usr/bin/env bash
# Guards Cargo features that expose test-only helpers.
#
# `sito-dnssec`'s deterministic signer/RRset helpers (`test_util`) produce real
# DNSSEC material and must never be compiled into a release binary. They are
# therefore behind `#[cfg(any(test, feature = "test-util"))]`, and only test
# crates or `[dev-dependencies]` sections may enable the feature. This checker
# pins that arrangement so a later `[dependencies]` edit cannot silently ship
# the helpers.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
LIB="${ROOT}/crates/sito-dnssec/src/lib.rs"
MANIFEST="${ROOT}/crates/sito-dnssec/Cargo.toml"
TEST_MANIFEST="${ROOT}/crates/sito-test/Cargo.toml"
RELEASE="${ROOT}/.github/workflows/release.yml"
DOCKERFILE="${ROOT}/Dockerfile"
TEST_ONLY_FEATURE="test-util"

failures=0
fail() {
    echo "FAIL: $*" >&2
    failures=$((failures + 1))
}

# 1. The module declaration is directly gated by exactly the supported form.
if ! awk '
    /^#\[cfg\(any\(test, feature = "test-util"\)\)\]$/ { pending = 1; next }
    /^pub mod test_util;$/ { if (pending) found = 1 }
    { pending = 0 }
    END { exit(found ? 0 : 1) }
' "${LIB}"; then
    fail "${LIB}: 'pub mod test_util;' is not directly behind #[cfg(any(test, feature = \"test-util\"))]"
else
    echo "ok - test_util module is gated behind test/test-util"
fi

# 2. The feature exists in sito-dnssec.
if ! grep -Eq "^${TEST_ONLY_FEATURE} = \[\]$" "${MANIFEST}"; then
    fail "${MANIFEST}: missing '${TEST_ONLY_FEATURE} = []' feature declaration"
else
    echo "ok - sito-dnssec declares the ${TEST_ONLY_FEATURE} feature"
fi

# 3. The test-only crate turns it on.
if ! grep -Fq "sito-dnssec = { workspace = true, features = [\"${TEST_ONLY_FEATURE}\"] }" "${TEST_MANIFEST}"; then
    fail "${TEST_MANIFEST}: sito-dnssec does not enable the ${TEST_ONLY_FEATURE} feature"
else
    echo "ok - sito-test enables the ${TEST_ONLY_FEATURE} feature"
fi

# 4. No normal `[dependencies]` section outside sito-test enables it. Dev
#    dependencies are allowed (unit tests in `sito` use the helpers), and so
#    is the defining crate.
for manifest in "${ROOT}"/crates/*/Cargo.toml; do
    [ "${manifest}" = "${TEST_MANIFEST}" ] && continue
    [ "${manifest}" = "${MANIFEST}" ] && continue
    section=""
    while IFS= read -r line; do
        case "${line}" in
            \[*\]) section="${line}" ;;
        esac
        if [ "${section}" = "[dependencies]" ] && [[ "${line}" == *"\"${TEST_ONLY_FEATURE}\""* ]]; then
            fail "${manifest}: ${TEST_ONLY_FEATURE} must not be enabled from [dependencies]"
        fi
    done <"${manifest}"
done
echo "ok - no production [dependencies] section enables ${TEST_ONLY_FEATURE}"

# 5. Release builds never mention it.
if grep -q -- "${TEST_ONLY_FEATURE}" "${RELEASE}"; then
    fail "${RELEASE}: release workflow enables ${TEST_ONLY_FEATURE}"
else
    echo "ok - release workflow keeps ${TEST_ONLY_FEATURE} out of the build"
fi
if grep -q -- "${TEST_ONLY_FEATURE}" "${DOCKERFILE}"; then
    fail "${DOCKERFILE}: image build enables ${TEST_ONLY_FEATURE}"
else
    echo "ok - Dockerfile keeps ${TEST_ONLY_FEATURE} out of the build"
fi

if [ "${failures}" -ne 0 ]; then
    echo "${failures} test-only feature gate check(s) failed" >&2
    exit 1
fi
echo "test-only feature gates OK"
