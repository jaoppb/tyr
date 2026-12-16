#!/usr/bin/env bash
# Stand-in for tests/live/run.sh in tests/live-contract-watch.sh. The answer for an image comes
# from $RUN_DIR/<tag>: "<outcome> <step> <server_version>" (outcome pass, fail or infra; "-" is no
# step). A tag without an answer is an infrastructure failure that writes no result. Every call
# is logged in $RUN_DIR/calls.
set -euo pipefail

image=$1
tag=${image##*:}
printf '%s\n' "$image" >>"${RUN_DIR}/calls"
[[ -f ${RUN_DIR}/${tag} ]] || exit 3
read -r outcome step version <"${RUN_DIR}/${tag}"
jq -n --arg image "$image" --arg outcome "$outcome" --arg step "$step" --arg version "$version" \
    '{image: $image, server_version: $version, outcome: $outcome,
      step: (if $step == "-" then null else $step end)}' >"$LIVE_RESULT"
case $outcome in
    pass) exit 0 ;;
    fail) exit 1 ;;
    *) exit 3 ;;
esac
