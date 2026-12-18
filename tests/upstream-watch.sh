#!/usr/bin/env bash
# Tests for scripts/upstream-watch.sh against canned GitHub API answers (no network).
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
here="${root}/tests/upstream-watch"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

export GITHUB_REPOSITORY=me/tyr
export REFERENCES="${here}/references.json"
export GH_BIN="${here}/gh-stub.sh"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# put <endpoint> <json>: answer a GET endpoint.
put() {
    printf '%s' "$2" | cat >"${STUB_DIR}/$(printf '%s' "$1" | tr -c 'A-Za-z0-9' _).json"
}

# new_case: a fresh stub directory where upstream has newer releases and no drift yet.
new_case() {
    STUB_DIR=$(mktemp -d -p "$work")
    export STUB_DIR
    # The newest matching release skips drafts, prereleases and other tag families.
    put 'repos/acme/alpha/releases?per_page=100&page=1' \
        '[{"tag_name":"2.0.0-rc1","draft":false,"prerelease":true},{"tag_name":"2.0.0","draft":false,"prerelease":false},{"tag_name":"1.0.0","draft":false,"prerelease":false}]'
    put 'repos/acme/beta/releases?per_page=100&page=1' \
        '[{"tag_name":"desktop-v9.9.9","draft":false,"prerelease":false},{"tag_name":"web-v2026.2.0","draft":true,"prerelease":false},{"tag_name":"web-v2026.1.5","draft":false,"prerelease":false}]'
    # acme/gamma cites nothing yet: it has releases and no compare answer, so a compare request
    # for it is an API error and fails the run.
    put 'repos/acme/gamma/releases?per_page=100&page=1' \
        '[{"tag_name":"v2026.2.0","draft":false,"prerelease":false}]'
    put 'repos/acme/alpha/compare/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa...2.0.0?per_page=100' \
        '{"files":[{"filename":"src/unrelated.rs","status":"modified"}]}'
    put 'repos/acme/beta/compare/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb...web-v2026.1.5?per_page=100' \
        '{"files":[{"filename":"README.md","status":"modified"}]}'
    put 'repos/me/tyr/issues?state=open&labels=type:chore,area:api,area:tooling&per_page=100' '[]'
}

drift() {
    put 'repos/acme/alpha/compare/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa...2.0.0?per_page=100' \
        '{"files":[{"filename":"src/one.rs","status":"modified"},{"filename":"src/new.rs","previous_filename":"src/two.rs","status":"renamed"},{"filename":"src/unrelated.rs","status":"modified"}]}'
}

writes() { find "${STUB_DIR}/writes" -type f 2>/dev/null | sort; }

# 1. No drift: nothing is written.
new_case
"${root}/scripts/upstream-watch.sh" >/dev/null
[[ -z $(writes) ]] || fail "no drift must not write: $(writes)"

# 2. Drift with no open issue: one issue, cited paths only, prefix-aware newest tag, links only.
new_case
drift
"${root}/scripts/upstream-watch.sh" >/dev/null
created="${STUB_DIR}/writes/POST_repos_me_tyr_issues.json"
[[ $(writes | wc -l) -eq 1 && -f $created ]] || fail "expected one issue creation: $(writes)"
body=$(jq -r .body "$created")
grep -q 'src/one.rs' <<<"$body" || fail "changed cited path missing"
grep -q 'src/two.rs' <<<"$body" || fail "renamed cited path missing"
grep -q 'compare/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa...2.0.0' <<<"$body" || fail "compare link missing"
grep -q '3-one' <<<"$body" || fail "contract section missing"
! grep -q 'unrelated.rs' <<<"$body" || fail "uncited path leaked into the issue"
! grep -q '### acme/beta' <<<"$body" || fail "repository without drift listed"
! grep -q '2.0.0-rc1' <<<"$body" || fail "prerelease picked"
[[ $(jq -r .title "$created") == 'chore: upstream references drifted' ]] || fail "title"
[[ $(jq -c .labels "$created") == '["type:chore","area:api","area:tooling"]' ]] || fail "labels"
first_body=$body

# 3. Same drift, issue already open: nothing is written.
new_case
drift
put 'repos/me/tyr/issues?state=open&labels=type:chore,area:api,area:tooling&per_page=100' \
    "$(jq -n --arg b "$first_body" '[{number:7,body:$b},{number:8,body:"unrelated",pull_request:{}}]')"
"${root}/scripts/upstream-watch.sh" >/dev/null
[[ -z $(writes) ]] || fail "unchanged drift must not write: $(writes)"

# 4. Drift grows and a newer tag appears: body edited in place and one comment, no new issue.
new_case
drift
put 'repos/me/tyr/issues?state=open&labels=type:chore,area:api,area:tooling&per_page=100' \
    "$(jq -n --arg b "${first_body//2.0.0;/1.9.0;}" '[{number:7,body:$b}]')"
"${root}/scripts/upstream-watch.sh" >/dev/null
[[ -f "${STUB_DIR}/writes/PATCH_repos_me_tyr_issues_7.json" ]] || fail "issue not updated: $(writes)"
[[ -f "${STUB_DIR}/writes/POST_repos_me_tyr_issues_7_comments.json" ]] || fail "no comment on a new tag: $(writes)"
[[ ! -f "${STUB_DIR}/writes/POST_repos_me_tyr_issues.json" ]] || fail "duplicate issue created"

# 5. Truncated compare (300 files): per-path commits decide.
new_case
put 'repos/acme/alpha/compare/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa...2.0.0?per_page=100' \
    "$(jq -n '{files: [range(300) | {filename: "f\(.)", status: "modified"}]}')"
put 'repos/acme/alpha/commits?sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&path=src/one.rs&per_page=1' '[{"sha":"c1"}]'
put 'repos/acme/alpha/commits?sha=2.0.0&path=src/one.rs&per_page=1' '[{"sha":"c2"}]'
put 'repos/acme/alpha/commits?sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&path=src/two.rs&per_page=1' '[{"sha":"c3"}]'
put 'repos/acme/alpha/commits?sha=2.0.0&path=src/two.rs&per_page=1' '[{"sha":"c3"}]'
"${root}/scripts/upstream-watch.sh" >/dev/null
body=$(jq -r .body "${STUB_DIR}/writes/POST_repos_me_tyr_issues.json")
grep -q 'src/one.rs' <<<"$body" || fail "fallback missed the changed path"
! grep -q 'src/two.rs' <<<"$body" || fail "fallback reported an unchanged path"

# 6. API error (no release fixture): the run fails and writes nothing.
new_case
drift
rm "${STUB_DIR}/repos_acme_beta_releases_per_page_100_page_1.json"
if "${root}/scripts/upstream-watch.sh" >/dev/null 2>&1; then
    fail "an API error must fail the run"
fi
[[ -z $(writes) ]] || fail "a failed run must not write: $(writes)"

# 7. No release with the pinned prefix: the run fails.
new_case
put 'repos/acme/beta/releases?per_page=100&page=1' '[{"tag_name":"desktop-v9.9.9","draft":false,"prerelease":false}]'
if "${root}/scripts/upstream-watch.sh" >/dev/null 2>&1; then
    fail "a missing release must fail the run"
fi

# 8. An entry with no cited path: its newest release is looked up, it is never compared and never
# listed, and its tag is tracked.
new_case
drift
out=$("${root}/scripts/upstream-watch.sh")
grep -q 'acme/gamma: no cited path yet (pinned v2026.1.0, newest release v2026.2.0)' <<<"$out" ||
    fail "the entry with no cited path was not reported: ${out}"
created="${STUB_DIR}/writes/POST_repos_me_tyr_issues.json"
! grep -q '### acme/gamma' "$created" || fail "an entry with no cited path listed as drift"
grep -q 'acme/gamma=v2026.2.0;' "$created" || fail "the tag of the entry with no cited path is not tracked"

# 9. An entry with no cited path whose repository has no release: the run fails.
new_case
rm "${STUB_DIR}/repos_acme_gamma_releases_per_page_100_page_1.json"
if "${root}/scripts/upstream-watch.sh" >/dev/null 2>&1; then
    fail "an unreachable repository must fail the run, cited or not"
fi

# 10. A missing `cited_paths` key is a parse error, not an empty list.
new_case
REFERENCES="${STUB_DIR}/no-key.json"
jq 'del(.references[2].cited_paths)' "${here}/references.json" >"$REFERENCES"
if "${root}/scripts/upstream-watch.sh" >/dev/null 2>&1; then
    fail "a missing cited_paths key must fail the run"
fi
[[ -z $(writes) ]] || fail "a failed run must not write: $(writes)"
REFERENCES="${here}/references.json"

echo "upstream-watch tests passed"
