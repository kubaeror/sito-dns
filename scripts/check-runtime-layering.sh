#!/usr/bin/env bash
set -euo pipefail
if cargo tree -p sito-runtime -e normal --locked | grep -Fq 'sito-transport'; then
    echo 'FAIL: sito-runtime must not depend on sito-transport' >&2
    exit 1
fi
echo 'runtime layering OK'
