#!/usr/bin/env bash
# Stand-in for `gh api` in tests/live-contract-watch.sh. GET endpoints are answered from
# $STUB_DIR/<endpoint with every non-alphanumeric character as _>.json; a missing or empty file is an
# API error. POST and PATCH bodies are recorded in $STUB_DIR/writes/<METHOD>_<endpoint>.json.
set -euo pipefail

[[ $1 == api ]] || exit 2
endpoint=$2
shift 2
method=GET
while (($#)); do
    case $1 in
        --method) method=$2; shift 2 ;;
        --input) shift 2 ;;
        *) exit 2 ;;
    esac
done
name=$(printf '%s' "$endpoint" | tr -c 'A-Za-z0-9' _)
if [[ $method == GET ]]; then
    # A missing or empty answer is an API error.
    [[ -s ${STUB_DIR}/${name}.json ]] || exit 1
    cat "${STUB_DIR}/${name}.json"
else
    mkdir -p "${STUB_DIR}/writes"
    cat >"${STUB_DIR}/writes/${method}_${name}.json"
fi
