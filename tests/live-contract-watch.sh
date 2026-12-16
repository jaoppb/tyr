#!/usr/bin/env bash
# Tests for scripts/live-contract-watch.sh against canned GitHub API answers and a stub for the
# live test (no network, no container).
# shellcheck disable=SC2016  # backticks in the grep patterns are literal Markdown
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
here="${root}/tests/live-contract-watch"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

export GITHUB_REPOSITORY=me/tyr
export REFERENCES="${here}/references.json"
export GH_BIN="${here}/gh-stub.sh"
export LIVE_RUN="${here}/run-stub.sh"
export LIVE_RUN_URL=https://example.test/run/1
issues_endpoint='repos/me/tyr/issues?state=open&labels=type:chore,area:api,area:tooling&per_page=100'
releases_endpoint='repos/acme/vault/releases?per_page=100&page=1'
state_pass='<!-- live-contract:state tag=1.1.0;result=pass -->'
state_fail='<!-- live-contract:state tag=1.1.0;result=fail -->'

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# put <endpoint> <json>: answer a GET endpoint. An empty answer makes the stub fail, as a gh
# error would.
put() {
    printf '%s' "$2" | cat >"${STUB_DIR}/$(printf '%s' "$1" | tr -c 'A-Za-z0-9' _).json"
}

# result <image tag> <outcome> <step> <version>
result() { printf '%s %s %s\n' "$2" "$3" "$4" >"${RUN_DIR}/$1"; }

# new_case: newest release 1.1.0 (the pin is 1.0.0), both images pass, no open issue, reporting on.
new_case() {
    STUB_DIR=$(mktemp -d -p "$work")
    RUN_DIR=$(mktemp -d -p "$work")
    export STUB_DIR RUN_DIR
    export LIVE_REPORT=1
    put "$releases_endpoint" \
        '[{"tag_name":"1.2.0-rc1","draft":false,"prerelease":true},{"tag_name":"1.3.0","draft":true,"prerelease":false},{"tag_name":"1.1.0","draft":false,"prerelease":false},{"tag_name":"1.0.0","draft":false,"prerelease":false}]'
    put "$issues_endpoint" '[]'
    result 1.1.0 pass - 1.1.0
    result 1.0.0 pass - 1.0.0
}

writes() { find "${STUB_DIR}/writes" -type f 2>/dev/null | sort; }
calls() { if [[ -f ${RUN_DIR}/calls ]]; then tr '\n' ' ' <"${RUN_DIR}/calls"; fi; }

# open_issue <number> <state line>: an open tracking issue (and an unrelated one).
open_issue() {
    local body
    body=$(printf '<!-- live-contract -->\n%s\n\nold body\n' "$2")
    put "$issues_endpoint" \
        "$(jq -n --arg b "$body" --argjson n "$1" '[{number:8,body:"unrelated",pull_request:{}},{number:$n,body:$b}]')"
}

# watch <expected exit>: runs the script and checks its exit code.
watch() {
    local rc=0
    "${root}/scripts/live-contract-watch.sh" >"${work}/out" 2>&1 || rc=$?
    [[ $rc -eq $1 ]] || { cat "${work}/out" >&2; fail "exit $rc, expected $1"; }
}

# created_body: the body of the issue the last run created.
created_body() { jq -r .body "${STUB_DIR}/writes/POST_repos_me_tyr_issues.json"; }

# 1. pass, pass: exit 0, no write; both images run and the output names tag, outcome and step.
new_case
watch 0
[[ -z $(writes) ]] || fail "pass/pass must not write: $(writes)"
[[ $(calls) == 'vaultwarden/server:1.1.0 vaultwarden/server:1.0.0 ' ]] || fail "calls: $(calls)"
grep -q 'tag=1.1.0 outcome=pass step=none' "${work}/out" || fail "output lacks the newest line"
grep -q 'tag=1.0.0 outcome=pass step=none' "${work}/out" || fail "output lacks the pin line"

# 2. pass, pass with an open failed issue: one recovery comment, state set to pass.
new_case
open_issue 7 "$state_fail"
watch 0
[[ $(writes | wc -l) -eq 2 ]] || fail "expected a comment and an edit: $(writes)"
jq -r .body "${STUB_DIR}/writes/POST_repos_me_tyr_issues_7_comments.json" | grep -q 'Passing again on `1.1.0`' || fail "recovery comment"
patched=$(jq -r .body "${STUB_DIR}/writes/PATCH_repos_me_tyr_issues_7.json")
grep -qF "$state_pass" <<<"$patched" || fail "state not set to pass"
grep -q 'old body' <<<"$patched" || fail "the failure record was dropped"

# 3. A later green run finds result=pass and does nothing.
new_case
open_issue 7 "$state_pass"
watch 0
[[ -z $(writes) ]] || fail "recovery must comment once: $(writes)"

# 4. newest passes, pin fails: exit 1, no issue write (the pin failure is in the log only).
new_case
result 1.0.0 fail sync 1.0.0
watch 1
[[ -z $(writes) ]] || fail "pin-only failure must not write: $(writes)"
grep -q 'tag=1.0.0 outcome=fail step=sync' "${work}/out" || fail "pin failure not logged"
new_case
result 1.0.0 fail sync 1.0.0
open_issue 7 "$state_fail"
watch 1
[[ $(writes | wc -l) -eq 2 ]] || fail "a pin failure still lets a passing newest recover: $(writes)"

# 5. newest fails, pin passes: one issue with the title, labels, both markers, and fields only.
new_case
result 1.1.0 fail decrypt 1.1.0
watch 1
[[ $(writes | wc -l) -eq 1 && -f "${STUB_DIR}/writes/POST_repos_me_tyr_issues.json" ]] || fail "expected one issue creation: $(writes)"
created="${STUB_DIR}/writes/POST_repos_me_tyr_issues.json"
[[ $(jq -r .title "$created") == 'chore: live contract test fails on the newest Vaultwarden' ]] || fail "title"
[[ $(jq -c .labels "$created") == '["type:chore","area:api","area:tooling"]' ]] || fail "labels"
body=$(created_body)
[[ $(sed -n 1p <<<"$body") == '<!-- live-contract -->' ]] || fail "marker"
[[ $(sed -n 2p <<<"$body") == "$state_fail" ]] || fail "state line"
grep -q 'Newest tag: `1.1.0`, server version reported: `1.1.0`' <<<"$body" || fail "newest tag and version"
grep -q 'Failed step: `decrypt`' <<<"$body" || fail "failed step"
grep -q 'Pinned tag: `1.0.0`, result: pass' <<<"$body" || fail "pin result"
grep -q 'Run: https://example.test/run/1' <<<"$body" || fail "run link"
grep -q 'bump the pins' <<<"$body" || fail "fixed paragraph"
# Nothing but the listed fields: four bullets, and no test output.
[[ $(grep -c '^- ' <<<"$body") -eq 4 ]] || fail "unexpected bullet lines"
first_body=$body

# 6. newest fails, pin fails: the same issue, the pin shown as failed.
new_case
result 1.1.0 fail seed 1.1.0
result 1.0.0 fail seed 1.0.0
watch 1
grep -q 'result: fail' <<<"$(created_body)" || fail "pin result"

# 7. newest fails, pin infra: the issue shows the pin as not run.
new_case
result 1.1.0 fail sync 1.1.0
result 1.0.0 infra start 1.0.0
watch 1
grep -q 'result: not run' <<<"$(created_body)" || fail "pin not run"

# 8. newest infra (the pin passes, or has no answer at all): exit 1, no write, even with an issue.
new_case
result 1.1.0 infra start 1.1.0
open_issue 7 "$state_fail"
watch 1
[[ -z $(writes) ]] || fail "infra must not write: $(writes)"
new_case
result 1.1.0 infra pull 1.1.0
result 1.0.0 infra pull 1.0.0
watch 1
[[ -z $(writes) ]] || fail "infra on both must not write: $(writes)"

# 9. Release lookup failed or no matching release: exit 1, no write, no test run.
new_case
put "$releases_endpoint" ''
watch 1
[[ -z $(writes) && -z $(calls) ]] || fail "a lookup failure must do nothing"
new_case
put "$releases_endpoint" '[{"tag_name":"1.2.0-rc1","draft":false,"prerelease":true},{"tag_name":"1.3.0","draft":true,"prerelease":false}]'
watch 1
[[ -z $(writes) && -z $(calls) ]] || fail "prereleases and drafts must be ignored"

# 10. The newest tag equals the pin: the test runs once and counts for both.
new_case
put "$releases_endpoint" '[{"tag_name":"1.0.0","draft":false,"prerelease":false}]'
watch 0
[[ $(calls) == 'vaultwarden/server:1.0.0 ' ]] || fail "should run once: $(calls)"
new_case
put "$releases_endpoint" '[{"tag_name":"1.0.0","draft":false,"prerelease":false}]'
result 1.0.0 fail login 1.0.0
watch 1
[[ $(calls) == 'vaultwarden/server:1.0.0 ' ]] || fail "should run once: $(calls)"
grep -q 'Pinned tag: `1.0.0`, result: fail' <<<"$(created_body)" || fail "the pin counts as the newest result"

# 11. An open issue is edited, not duplicated; the same tag and result does not comment again.
new_case
result 1.1.0 fail decrypt 1.1.0
put "$issues_endpoint" "$(jq -n --arg b "$first_body" '[{number:7,body:$b}]')"
watch 1
[[ -z $(writes) ]] || fail "same tag and result must write nothing: $(writes)"
# A different tag: body edited in place and one comment, no new issue.
new_case
result 1.1.0 fail decrypt 1.1.0
put "$issues_endpoint" "$(jq -n --arg b "${first_body//tag=1.1.0;/tag=1.0.5;}" '[{number:7,body:$b}]')"
watch 1
[[ -f "${STUB_DIR}/writes/PATCH_repos_me_tyr_issues_7.json" ]] || fail "issue not updated: $(writes)"
[[ -f "${STUB_DIR}/writes/POST_repos_me_tyr_issues_7_comments.json" ]] || fail "no comment on a new tag: $(writes)"
[[ ! -f "${STUB_DIR}/writes/POST_repos_me_tyr_issues.json" ]] || fail "duplicate issue created"
# A failure after the issue was marked passing again: comment and edit.
new_case
result 1.1.0 fail decrypt 1.1.0
put "$issues_endpoint" "$(jq -n --arg b "${first_body//result=fail/result=pass}" '[{number:7,body:$b}]')"
watch 1
[[ -f "${STUB_DIR}/writes/POST_repos_me_tyr_issues_7_comments.json" ]] || fail "no comment after a recovery: $(writes)"
grep -qF "$state_fail" <<<"$(jq -r .body "${STUB_DIR}/writes/PATCH_repos_me_tyr_issues_7.json")" || fail "state not reset to fail"

# 12. LIVE_REPORT=0 (and unset) makes no write in any row, even with an open failed issue.
for row in pass-pass pass-fail fail-pass fail-fail fail-infra infra-pass; do
    new_case
    export LIVE_REPORT=0
    open_issue 7 "$state_fail"
    case $row in
        pass-pass) ;;
        pass-fail) result 1.0.0 fail sync 1.0.0 ;;
        fail-pass) result 1.1.0 fail sync 1.1.0 ;;
        fail-fail) result 1.1.0 fail sync 1.1.0; result 1.0.0 fail sync 1.0.0 ;;
        fail-infra) result 1.1.0 fail sync 1.1.0; result 1.0.0 infra start 1.0.0 ;;
        infra-pass) result 1.1.0 infra start 1.1.0 ;;
    esac
    expected=1
    [[ $row == pass-pass ]] && expected=0
    watch "$expected"
    [[ -z $(writes) ]] || fail "LIVE_REPORT=0 wrote in row $row: $(writes)"
done
new_case
unset LIVE_REPORT
result 1.1.0 fail sync 1.1.0
watch 1
[[ -z $(writes) ]] || fail "an unset LIVE_REPORT wrote: $(writes)"

# 13. A gh error (the issue list) fails the run and leaves no partial update.
new_case
result 1.1.0 fail sync 1.1.0
put "$issues_endpoint" ''
watch 1
[[ -z $(writes) ]] || fail "a failed lookup must not write: $(writes)"

echo "live-contract-watch tests passed"
