#!/usr/bin/env bash
# The drift alarm of the live contract test (#20): run tests/live/run.sh (#87) against the newest
# Vaultwarden release and against the pinned one, and keep one tracking issue in step with the
# newest image's result.
#
# Newest fails and the pin passes: upstream drifted. Both fail: `tyr` or the test broke. The
# newest image is the `vaultwarden/server` tag of the newest non-draft, non-prerelease release
# (the rule of scripts/upstream-watch.sh); it is not pinned by digest, by design.
#
# Environment:
#   GITHUB_REPOSITORY  owner/name of the repository holding the tracking issue (required)
#   REFERENCES         path to references.json (default: the bitwarden-contracts manifest)
#   LIVE_REPORT        1 writes the tracking issue; anything else never calls a writing API
#   LIVE_RUN_URL       the link to the workflow run, shown in the issue
#   LIVE_RUN          the test command, called as `$LIVE_RUN <image>` with LIVE_RESULT set
#                      (default: tests/live/run.sh)
#   GH_BIN             the gh executable (default: gh); the tests point it at a stub
# Exit 0 when both images pass, 1 otherwise. Any gh or parse error fails the run with no partial
# issue update. The issue holds tags, step names and a link, never test output (TM-LEAK-1, 7).
# shellcheck disable=SC2016  # backticks in the printf formats are literal Markdown
set -euo pipefail

: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
references="${REFERENCES:-docs/architecture/bitwarden-contracts/references.json}"
live_run="${LIVE_RUN:-${here}/../tests/live/run.sh}"
report="${LIVE_REPORT:-0}"
run_url="${LIVE_RUN_URL:-unknown}"
marker='<!-- live-contract -->'
title='chore: live contract test fails on the newest Vaultwarden'
labels='type:chore,area:api,area:tooling'
max_release_pages=10

gh_api() {
    "${GH_BIN:-gh}" api "$@"
}

# The newest non-draft, non-prerelease release tag that starts with the pinned tag's prefix.
newest_tag() {
    local repo=$1 pinned=$2 prefix page releases tag
    prefix=${pinned%%[0-9]*}
    for ((page = 1; page <= max_release_pages; page++)); do
        releases=$(gh_api "repos/${repo}/releases?per_page=100&page=${page}") || return 1
        tag=$(jq -r --arg prefix "$prefix" '
            map(select((.draft | not) and (.prerelease | not) and (.tag_name | startswith($prefix))))
            | (.[0].tag_name // empty)' <<<"$releases") || return 1
        if [[ -n $tag ]]; then
            printf '%s\n' "$tag"
            return 0
        fi
        if [[ $(jq 'length' <<<"$releases") -lt 100 ]]; then
            break
        fi
    done
    echo "error: no release of ${repo} matches the tag prefix '${prefix}'" >&2
    return 1
}

# Set by run_image.
newest_outcome='' newest_step='' newest_version='' pin_outcome=''
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# run_image <label> <tag>: runs the test, prints `tag outcome step`, and sets
# <label>_outcome, <label>_step and <label>_version. The outcome comes from the exit code
# (0 pass, 1 fail, anything else infra); the step and the server version from LIVE_RESULT.
run_image() {
    local label=$1 tag=$2 rc=0 outcome step version result="${work}/${1}.json"
    echo "live-contract-watch: ${label}: vaultwarden/server:${tag}"
    LIVE_RESULT=$result "$live_run" "vaultwarden/server:${tag}" || rc=$?
    case $rc in
        0) outcome=pass ;;
        1) outcome=fail ;;
        *) outcome=infra ;;
    esac
    step=$(jq -r '.step // ""' "$result" 2>/dev/null) || step=''
    version=$(jq -r '.server_version // ""' "$result" 2>/dev/null) || version=''
    [[ $step =~ ^[a-z-]+$ ]] || step=''
    [[ $version =~ ^[0-9A-Za-z._+-]+$ ]] || version=''
    printf -v "${label}_outcome" '%s' "$outcome"
    printf -v "${label}_step" '%s' "$step"
    printf -v "${label}_version" '%s' "$version"
    echo "live-contract-watch: ${label}: tag=${tag} outcome=${outcome} step=${step:-none}"
}

repo=$(jq -er '.references[] | select(.short_name == "VW") | .repo' "$references")
pin=$(jq -er '.references[] | select(.short_name == "VW") | .tag' "$references")

if ! newest=$(newest_tag "$repo" "$pin"); then
    echo "live-contract-watch: the release lookup failed; nothing to report" >&2
    exit 1
fi

run_image newest "$newest"
if [[ $newest == "$pin" ]]; then
    pin_outcome=$newest_outcome
    echo "live-contract-watch: pin: the newest tag is the pin, one run counts for both"
else
    run_image pin "$pin"
fi

status=0
[[ $newest_outcome == pass && $pin_outcome == pass ]] || status=1

# Only a pass or a fail of the newest image says something about drift.
if [[ $report != 1 || $newest_outcome == infra ]]; then
    exit "$status"
fi

result_word=fail
[[ $newest_outcome == pass ]] && result_word=pass
state_line=$(printf '<!-- live-contract:state tag=%s;result=%s -->' "$newest" "$result_word")

existing=$(gh_api "repos/${GITHUB_REPOSITORY}/issues?state=open&labels=${labels}&per_page=100" |
    jq -c --arg marker "$marker" \
        '[.[] | select((.pull_request | not) and ((.body // "") | contains($marker)))] | .[0] // empty')

post_comment() {
    jq -n --arg body "$2" '{body: $body}' |
        gh_api "repos/${GITHUB_REPOSITORY}/issues/${1}/comments" --method POST --input - >/dev/null
}

patch_body() {
    jq -n --arg body "$2" '{body: $body}' |
        gh_api "repos/${GITHUB_REPOSITORY}/issues/${1}" --method PATCH --input - >/dev/null
}

if [[ $newest_outcome == pass ]]; then
    [[ -n $existing ]] || exit "$status"
    old_body=$(jq -r '.body' <<<"$existing")
    old_result=$(sed -n 's/^<!-- live-contract:state tag=.*;result=\(fail\|pass\) -->$/\1/p' <<<"$old_body")
    [[ $old_result == fail ]] || exit "$status"
    number=$(jq -r '.number' <<<"$existing")
    # The comment goes first: a failed edit then repeats it, a failed comment is never lost.
    post_comment "$number" "Passing again on \`${newest}\`. A person closes this issue after deciding whether the pins need a bump."
    new_body=$(
        while IFS= read -r line; do
            [[ $line == '<!-- live-contract:state tag='*';result=fail -->' ]] && line=$state_line
            printf '%s\n' "$line"
        done <<<"$old_body"
    )
    patch_body "$number" "$new_body"
    echo "Commented on issue #${number}: passing again on ${newest}."
    exit "$status"
fi

case $pin_outcome in
    pass) pin_text=pass ;;
    fail) pin_text=fail ;;
    *) pin_text='not run' ;;
esac
body=$(
    printf '%s\n%s\n\n' "$marker" "$state_line"
    printf 'The live contract test (#20) fails on the newest Vaultwarden release.\n\n'
    printf -- '- Newest tag: `%s`, server version reported: `%s`\n' "$newest" "${newest_version:-unknown}"
    printf -- '- Failed step: `%s`\n' "${newest_step:-unknown}"
    printf -- '- Pinned tag: `%s`, result: %s\n' "$pin" "$pin_text"
    printf -- '- Run: %s\n\n' "$run_url"
    printf 'What to do: rerun the workflow; if it fails again, compare the failed step with `docs/architecture/bitwarden-contracts.md`; when upstream changed a contract, bump the pins in a pull request that follows the pin-bump rule of that document. A person closes this issue.\n'
)

if [[ -z $existing ]]; then
    jq -n --arg title "$title" --arg body "$body" --arg labels "$labels" \
        '{title: $title, body: $body, labels: ($labels | split(","))}' |
        gh_api "repos/${GITHUB_REPOSITORY}/issues" --method POST --input - >/dev/null
    echo "Opened the tracking issue."
    exit "$status"
fi

number=$(jq -r '.number' <<<"$existing")
old_body=$(jq -r '.body' <<<"$existing")
old_tag=$(sed -n 's/^<!-- live-contract:state tag=\(.*\);result=\(fail\|pass\) -->$/\1/p' <<<"$old_body")
old_result=$(sed -n 's/^<!-- live-contract:state tag=.*;result=\(fail\|pass\) -->$/\1/p' <<<"$old_body")
if [[ $old_tag != "$newest" || $old_result != fail ]]; then
    post_comment "$number" "Still failing: the newest tag is \`${newest}\`, failed step \`${newest_step:-unknown}\`. The issue body has the details."
    echo "Commented on issue #${number}."
fi
if [[ $old_body != "$body" ]]; then
    patch_body "$number" "$body"
    echo "Updated issue #${number}."
fi
exit "$status"
