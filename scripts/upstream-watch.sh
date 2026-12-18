#!/usr/bin/env bash
# Report drift of the upstream references pinned in references.json (#19).
#
# For each pinned repository it finds the newest release tag, asks the GitHub compare API which
# cited paths changed since the pinned commit, and opens or updates one tracking issue listing
# those paths. It only reads paths and statuses: no upstream content is fetched or written, and
# the pins are never moved (that happens in a PR that re-verifies the contracts, #15).
#
# Environment:
#   GITHUB_REPOSITORY  owner/name of the repository holding the tracking issue (required)
#   REFERENCES         path to references.json (default: the bitwarden-contracts manifest)
#   GH_BIN             the gh executable (default: gh); the tests point it at a stub
# An entry whose `cited_paths` is `[]` (a reference nothing cites yet) still has its newest release
# looked up, so a wrong repository or tag family fails the run, but no compare is requested. A
# missing `cited_paths` key is a parse error.
# Any API or parse error fails the run with no partial issue update. Drift is not a failure.
# shellcheck disable=SC2016  # backticks in the printf formats are literal Markdown
set -euo pipefail

: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
references="${REFERENCES:-docs/architecture/bitwarden-contracts/references.json}"
marker='<!-- upstream-watch -->'
title='chore: upstream references drifted'
labels='type:chore,area:api,area:tooling'
max_release_pages=10

gh_api() {
    "${GH_BIN:-gh}" api "$@"
}

# The newest non-draft, non-prerelease release tag that starts with the pinned tag's prefix
# (`web-v2026.11.3` -> `web-v`, `1.37.5` -> no prefix).
newest_tag() {
    local repo=$1 pinned=$2 prefix page releases tag
    prefix=${pinned%%[0-9]*}
    for ((page = 1; page <= max_release_pages; page++)); do
        releases=$(gh_api "repos/${repo}/releases?per_page=100&page=${page}")
        tag=$(jq -r --arg prefix "$prefix" '
            map(select((.draft | not) and (.prerelease | not) and (.tag_name | startswith($prefix))))
            | (.[0].tag_name // empty)' <<<"$releases")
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

# Changed cited paths as `path<TAB>status` lines, through the compare API.
changed_paths() {
    local repo=$1 sha=$2 tag=$3 paths_json=$4 compare count
    compare=$(gh_api "repos/${repo}/compare/${sha}...${tag}?per_page=100")
    count=$(jq '.files | length' <<<"$compare")
    if ((count >= 300)); then
        # The compare file list is capped at 300 files: ask per path instead.
        changed_paths_by_commit "$repo" "$sha" "$tag" "$paths_json"
        return
    fi
    jq -r --argjson cited "$paths_json" '
        .files[]
        | select((.filename | IN($cited[])) or ((.previous_filename // "") | IN($cited[])))
        | "\(if (.filename | IN($cited[])) then .filename else .previous_filename end)\t\(.status)"' \
        <<<"$compare"
}

# Fallback for a truncated compare: a path changed when its newest commit differs between the pin
# and the tag.
changed_paths_by_commit() {
    local repo=$1 sha=$2 tag=$3 paths_json=$4 path at_pin at_tag
    while IFS= read -r path; do
        at_pin=$(gh_api "repos/${repo}/commits?sha=${sha}&path=${path}&per_page=1" | jq -r '.[0].sha // ""')
        at_tag=$(gh_api "repos/${repo}/commits?sha=${tag}&path=${path}&per_page=1" | jq -r '.[0].sha // ""')
        if [[ $at_pin != "$at_tag" ]]; then
            printf '%s\tchanged\n' "$path"
        fi
    done < <(jq -r '.[]' <<<"$paths_json")
}

sections=$(mktemp)
tags=''
trap 'rm -f "$sections"' EXIT

count=$(jq '.references | length' "$references")
for ((i = 0; i < count; i++)); do
    repo=$(jq -er ".references[$i].repo" "$references")
    pinned=$(jq -er ".references[$i].tag" "$references")
    sha=$(jq -er ".references[$i].sha" "$references")
    paths_json=$(jq -ec "[.references[$i].cited_paths[].path]" "$references")
    tag=$(newest_tag "$repo" "$pinned")
    tags+="${repo}=${tag};"
    if [[ $paths_json == '[]' ]]; then
        # A reference nothing cites yet: its repository and tag family were checked, no compare.
        echo "${repo}: no cited path yet (pinned ${pinned}, newest release ${tag})"
        continue
    fi
    changed=$(changed_paths "$repo" "$sha" "$tag" "$paths_json")
    if [[ -z $changed ]]; then
        echo "${repo}: no cited path changed between ${pinned} and ${tag}"
        continue
    fi
    echo "${repo}: cited paths changed between ${pinned} and ${tag}"
    {
        printf '### %s\n\n' "$repo"
        printf 'Pinned `%s` (`%s`), newest release `%s`: [compare](https://github.com/%s/compare/%s...%s)\n\n' \
            "$pinned" "${sha:0:12}" "$tag" "$repo" "$sha" "$tag"
        while IFS=$'\t' read -r path status; do
            doc_sections=$(jq -r --arg p "$path" \
                '.references['"$i"'].cited_paths[] | select(.path == $p) | .sections | map("`" + . + "`") | join(", ")' \
                "$references")
            printf -- '- [`%s`](https://github.com/%s/commits/%s/%s) (%s); contract sections: %s\n' \
                "$path" "$repo" "$tag" "$path" "$status" "$doc_sections"
        done <<<"$changed"
        printf '\n'
    } >>"$sections"
done

if [[ ! -s $sections ]]; then
    echo "No cited path changed; nothing to report."
    exit 0
fi

body=$(
    printf '%s\n' "$marker"
    printf '<!-- upstream-watch:tags %s -->\n\n' "$tags"
    printf 'Cited paths of the upstream references changed since the pins in `%s`. Re-verify the contract sections listed below, then bump the pins and regenerate the known-answer vectors in one PR (#15). This issue lists paths and links only.\n\n' "$references"
    cat "$sections"
)

existing=$(gh_api "repos/${GITHUB_REPOSITORY}/issues?state=open&labels=${labels}&per_page=100" |
    jq -c --arg marker "$marker" \
        '[.[] | select((.pull_request | not) and ((.body // "") | contains($marker)))] | .[0] // empty')

if [[ -z $existing ]]; then
    jq -n --arg title "$title" --arg body "$body" --arg labels "$labels" \
        '{title: $title, body: $body, labels: ($labels | split(","))}' |
        gh_api "repos/${GITHUB_REPOSITORY}/issues" --method POST --input - >/dev/null
    echo "Opened the tracking issue."
    exit 0
fi

number=$(jq -r '.number' <<<"$existing")
old_tags=$(jq -r '.body' <<<"$existing" | sed -n 's/^<!-- upstream-watch:tags \(.*\) -->$/\1/p')
if [[ $(jq -r '.body' <<<"$existing") != "$body" ]]; then
    jq -n --arg body "$body" '{body: $body}' |
        gh_api "repos/${GITHUB_REPOSITORY}/issues/${number}" --method PATCH --input - >/dev/null
    echo "Updated issue #${number}."
else
    echo "Issue #${number} is already up to date."
fi
if [[ $old_tags != "$tags" ]]; then
    jq -n --arg body "A newer upstream release was found. The issue body lists the current drift." '{body: $body}' |
        gh_api "repos/${GITHUB_REPOSITORY}/issues/${number}/comments" --method POST --input - >/dev/null
    echo "Commented on issue #${number}: the newest tags changed."
fi
