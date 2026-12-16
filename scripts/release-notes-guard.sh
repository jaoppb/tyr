#!/usr/bin/env bash
# Fail a pre-1.0 release whose changelog section has no `Security status` heading (TM-REL-3, #40).
#
# Usage: release-notes-guard.sh <version> [changelog]
#   <version>    the release version without the tag prefix (0.1.0, 0.1.0-rc.1)
#   [changelog]  default CHANGELOG.md
# With no `## [<version>]` section the guard passes (the version is not released yet); from 1.0.0
# on it passes too. Otherwise the section must hold a heading (any level) whose text is
# `Security status`.
set -euo pipefail

version="${1:?usage: release-notes-guard.sh <version> [changelog]}"
changelog="${2:-CHANGELOG.md}"
version="${version#v}"

major="${version%%.*}"
[[ "$major" =~ ^[0-9]+$ ]] || { echo "release-notes-guard: bad version '$version'" >&2; exit 2; }
[ "$major" -ge 1 ] && exit 0

section=$(awk -v header="## [$version]" '
    index($0, header) == 1 { rest = substr($0, length(header) + 1); if (rest == "" || rest ~ /^ /) { found = 1; next } }
    found && /^## / { exit }
    found { print }
' "$changelog")

# Not a release yet: no section for this version.
grep -q "^## \[$version\]" "$changelog" || exit 0

if ! grep -Eq '^#{1,6}[[:space:]]+Security status[[:space:]]*$' <<<"$section"; then
    echo "release-notes-guard: the $version section of $changelog has no 'Security status' heading (TM-REL-3)" >&2
    exit 1
fi
