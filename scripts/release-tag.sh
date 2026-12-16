#!/usr/bin/env bash
# Print the release tag a Release run works with (#40). Run it inside the dev shell.
#
# Usage: release-tag.sh [tag]
# With a tag (a real release) it checks the tag against the workspace version
# (`tools release check --tag`) and prints it. Without one (a rehearsal) it prints the tag of the
# current workspace version, used in file names only: nothing is tagged.
set -euo pipefail

tag="${1:-}"
if [ -n "$tag" ]; then
    tools release check --tag "$tag" >&2
    echo "$tag"
else
    echo "v$(cargo pkgid -p tyr-cli --locked | sed 's/.*[#@]//')"
fi
