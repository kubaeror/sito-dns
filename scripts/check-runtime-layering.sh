#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT}"
if ! tree="$(cargo tree -p sito-runtime -e normal --all-features --locked --prefix none 2>&1)"; then
    echo 'FAIL: cargo tree failed; cannot verify runtime layering' >&2
    printf '%s\n' "${tree}" >&2
    exit 1
fi
if grep -Eq '^sito-transport v' <<<"${tree}"; then
    echo 'FAIL: sito-runtime must not depend on sito-transport' >&2
    exit 1
fi
echo 'runtime layering OK'
