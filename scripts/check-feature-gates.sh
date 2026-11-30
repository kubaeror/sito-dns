#!/usr/bin/env bash
# Guards Cargo features that expose test-only helpers.
#
# `sito-dnssec`'s deterministic signer/RRset helpers (`test_util`) produce real
# DNSSEC material and must never be compiled into a release binary. They are
# therefore behind `#[cfg(any(test, feature = "test-util"))]`, and only test
# crates or `[dev-dependencies]` sections may enable the feature. This checker
# pins that arrangement, the workspace default members and the documented
# source-build commands so a later `[dependencies]`/docs edit cannot silently
# ship the helpers.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
LIB="${ROOT}/crates/sito-dnssec/src/lib.rs"
MANIFEST="${ROOT}/crates/sito-dnssec/Cargo.toml"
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

# 3-5. Manifest dependency tables, the workspace default members and the
# documented source-build commands. Parsed with `tomllib` so table syntax
# (`[dependencies.<crate>]`, `[target.'cfg(...)'.dependencies]`) and feature
# arrays are understood instead of matched line by line.
if ! python3 - "${ROOT}" "${TEST_ONLY_FEATURE}" <<'PY'
import sys
import tomllib
from pathlib import Path

root = Path(sys.argv[1])
feature = sys.argv[2]
dns = "sito-dnssec"

manifest_problems: list[str] = []
doc_problems: list[str] = []
default_member_problems: list[str] = []


def dep_features(dep: object) -> list[str]:
    if isinstance(dep, dict):
        features = dep.get("features", [])
        if isinstance(features, list):
            return [item for item in features if isinstance(item, str)]
    return []


def check_normal_table(table: object, where: str, path: Path, allow_test_crate: bool) -> None:
    if not isinstance(table, dict):
        return
    for name, dep in table.items():
        if feature in dep_features(dep):
            if allow_test_crate and name == dns:
                continue
            manifest_problems.append(
                f"{path}: {where} dependency '{name}' enables {feature}"
            )


def check_normal_manifest(manifest: dict, path: Path, allow_test_crate: bool) -> None:
    check_normal_table(manifest.get("dependencies"), "dependencies", path, allow_test_crate)
    check_normal_table(
        manifest.get("build-dependencies"), "build-dependencies", path, allow_test_crate
    )
    targets = manifest.get("target", {})
    if isinstance(targets, dict):
        for cfg, body in targets.items():
            if not isinstance(body, dict):
                continue
            for key in ("dependencies", "build-dependencies"):
                check_normal_table(body.get(key), f"target.'{cfg}'.{key}", path, allow_test_crate)


def enables_sito_dnssec_test_util(manifest: dict) -> bool:
    tables = [manifest.get("dependencies")]
    targets = manifest.get("target", {})
    if isinstance(targets, dict):
        tables.extend(
            body.get("dependencies") for body in targets.values() if isinstance(body, dict)
        )
    for table in tables:
        if not isinstance(table, dict):
            continue
        dep = table.get(dns)
        if feature in dep_features(dep):
            return True
    return False


root_manifest_path = root / "Cargo.toml"
root_manifest = tomllib.loads(root_manifest_path.read_text(encoding="utf-8"))

# `[workspace.dependencies]` is inherited by every member; enabling the
# test-only feature there would leak it into normal builds.
workspace = root_manifest.get("workspace", {})
if isinstance(workspace, dict):
    check_normal_table(
        workspace.get("dependencies"), "workspace.dependencies", root_manifest_path, False
    )
    default_members = workspace.get("default-members")
    if default_members != ["crates/sito"]:
        default_member_problems.append(
            f"{root_manifest_path}: workspace.default-members must be [\"crates/sito\"] "
            f"(found {default_members!r}); a bare `cargo build` must not select sito-test"
        )

test_manifest = root / "crates" / "sito-test" / "Cargo.toml"
test_manifest_data = tomllib.loads(test_manifest.read_text(encoding="utf-8"))
if not enables_sito_dnssec_test_util(test_manifest_data):
    manifest_problems.append(
        f"{test_manifest}: sito-test must enable {dns}/{feature} for its DNSSEC fixtures"
    )
else:
    print(f"ok - sito-test enables the {feature} feature")

for path in sorted((root / "crates").glob("*/Cargo.toml")):
    manifest = tomllib.loads(path.read_text(encoding="utf-8"))
    crate = path.parent.name
    allow_test_crate = crate == "sito-test"
    if crate not in {"sito-dnssec", "sito-test"}:
        check_normal_manifest(manifest, path, allow_test_crate)
    # A feature of any member must not forward-enable the test-only helper.
    for name, values in manifest.get("features", {}).items():
        if not isinstance(values, list):
            continue
        for value in values:
            if value == f"{dns}/{feature}" or (value == feature and crate != "sito-dnssec"):
                manifest_problems.append(
                    f"{path}: feature '{name}' forwards {value}"
                )

# Documented manual release builds must select the binary explicitly. The
# workspace default is already `crates/sito`, but `-p sito` keeps the command
# correct even if a developer opts into another workspace member.
docs = [root / "README.md", *sorted((root / "docs").rglob("*.md"))]
for path in docs:
    if not path.is_file():
        continue
    lines = path.read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines):
        if '--features "embed-ui,ha,mimalloc"' not in line:
            continue
        window = (lines[index - 1] if index else "") + "\n" + line
        if "-p sito" not in window:
            doc_problems.append(
                f"{path.relative_to(root)}:{index + 1}: release build command lacks -p sito"
            )

if manifest_problems:
    for problem in manifest_problems:
        print(f"FAIL: {problem}")
else:
    print(f"ok - no production dependency table or feature forwards {feature}")

if default_member_problems:
    for problem in default_member_problems:
        print(f"FAIL: {problem}")
else:
    print("ok - workspace default members select only crates/sito")

if doc_problems:
    for problem in doc_problems:
        print(f"FAIL: {problem}")
else:
    print("ok - documented release build commands target -p sito")

sys.exit(1 if (manifest_problems or default_member_problems or doc_problems) else 0)
PY
then
    failures=$((failures + 1))
fi

# 6. The default (bare `cargo build`) feature graph must not contain the
# test-only DNSSEC feature. This is the end-to-end proof that the
# default-members and dependency-table checks above compose correctly.
if command -v cargo >/dev/null 2>&1; then
    if ! default_tree="$(cargo tree -e normal -e features --locked 2>/dev/null)"; then
        fail "cargo tree failed while checking the default feature graph"
    elif grep -Fq "sito-dnssec feature \"${TEST_ONLY_FEATURE}\"" <<<"${default_tree}"; then
        fail "the default workspace build graph enables ${TEST_ONLY_FEATURE}"
    else
        echo "ok - default workspace build graph excludes ${TEST_ONLY_FEATURE}"
    fi
else
    echo "ok - cargo unavailable; skipped the default feature graph check"
fi

# 7. Release builds never mention it.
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
