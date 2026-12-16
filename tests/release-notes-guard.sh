#!/usr/bin/env bash
# Offline test of scripts/release-notes-guard.sh (#40) against canned changelogs.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
guard="$root/scripts/release-notes-guard.sh"
fixtures="$root/tests/release-notes-guard"
failed=0

expect() { # <exit status> <description> <version> <fixture>
    local want="$1" name="$2" status=0
    "$guard" "$3" "$fixtures/$4" >/dev/null 2>&1 || status=$?
    if [ "$status" -ne "$want" ]; then
        echo "FAIL: $name: exit $status, want $want" >&2
        failed=1
    else
        echo "ok: $name"
    fi
}

expect 0 "section with the Security status heading passes" 0.1.0 with-heading.md
expect 1 "pre-1.0 section without the heading fails" 0.1.0 without-heading.md
expect 0 "no section for the version passes" 0.0.0 no-section.md
expect 0 "1.0.0 without the heading passes" 1.0.0 one-zero.md
expect 0 "a tag prefix is accepted" v0.1.0 with-heading.md

exit "$failed"
