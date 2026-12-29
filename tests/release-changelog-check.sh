#!/usr/bin/env bash
# Offline test of the `Security status` section tools.toml requires until 1.0.0 (TM-REL-3, #119),
# against canned changelogs: the gate of the tag job and the notes of the publish job.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fixtures="$root/tests/release-changelog-check"
failed=0

expect() { # <exit status> <description> <fixture> <tools release arguments>...
    local want="$1" name="$2" fixture="$3" status=0
    shift 3
    tools --config "$root/tools.toml" release "$@" --changelog "$fixtures/$fixture" \
        >/dev/null 2>&1 || status=$?
    if [ "$status" -ne "$want" ]; then
        echo "FAIL: $name: exit $status, want $want" >&2
        failed=1
    else
        echo "ok: $name"
    fi
}

expect 0 "section with the Security status heading passes" with-heading.md changelog check 0.1.0
expect 1 "pre-1.0 section without the heading fails" without-heading.md changelog check 0.1.0
expect 0 "no section for the version passes the check" no-section.md changelog check 0.0.0
expect 0 "1.0.0 without the heading passes" one-zero.md changelog check 1.0.0
expect 0 "a tag is accepted" with-heading.md changelog check v0.1.0
expect 2 "a changelog that cannot be read is not a pass" absent.md changelog check 0.1.0
expect 0 "notes of a section with the heading are written" with-heading.md notes v0.1.0
expect 1 "notes of a section without the heading are refused" without-heading.md notes v0.1.0
expect 1 "notes of a missing section are refused" no-section.md notes v0.1.0

exit "$failed"
