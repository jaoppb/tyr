#!/bin/sh
# tyr v0.1.0 acceptance scenario: login -> unlock -> sync -> list -> get -> totp.
# Specified in docs/architecture/cli-surface.md section 10. CI runs it through tests/live/run.sh
# (`just acceptance`, #39) against a throwaway Vaultwarden, once per account.
#
# Run it once per account: once against a PBKDF2 account, once against an Argon2id account.
# The no-terminal case of step 3 uses `setsid -w` and is skipped where setsid is absent.
#
# Tools: tyr, tyr-agent, jq, oathtool, check-jsonschema.
#
# Fixture (synthetic values only, TM-LEAK-7). One vaultwarden account with TOTP as its second
# factor, one folder, and three login items:
#   unique  one item with a unique name, the fixture password, a TOTP seed, in the folder
#   dup-a   one item named TYR_ACC_DUP_NAME with username TYR_ACC_DUP_USER_A, no TOTP seed
#   dup-b   one item named TYR_ACC_DUP_NAME with username TYR_ACC_DUP_USER_B, no TOTP seed
#
# Environment (all required unless a default is shown):
#   TYR_ACC_SERVER            vaultwarden base URL
#   TYR_ACC_EMAIL             account email
#   TYR_ACC_PASSWORD          master password
#   TYR_ACC_ACCOUNT_TOTP_SEED base32 seed of the account's second factor
#   TYR_ACC_FOLDER            folder name
#   TYR_ACC_UNIQUE_NAME       name of the unique item
#   TYR_ACC_UNIQUE_PASSWORD   its password
#   TYR_ACC_UNIQUE_TOTP_SEED  base32 seed of its TOTP
#   TYR_ACC_UNIQUE_URI        its one URI, stored with the exact match rule
#   TYR_ACC_DUP_NAME          the shared name of dup-a and dup-b
#   TYR_ACC_DUP_USER_A        username of dup-a
#   TYR_ACC_DUP_USER_B        username of dup-b
#   TYR_ACC_TOTP_LAST_STEP    30-second step of the last account code already used at the server
#                             (default: 0); a login code is never reused, so the script waits for a
#                             newer step
#   TYR_BIN                   tyr binary (default: tyr)
#   TYR_AGENT_BIN             tyr-agent binary (default: tyr-agent)
#
# Exit 0 when every assertion held; otherwise 1 with the failed step on stderr.
set -eu

TYR=${TYR_BIN:-tyr}
AGENT=${TYR_AGENT_BIN:-tyr-agent}
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
SCHEMA=$HERE/cli-output.schema.json
MISSING_NAME="tyr-acc-no-such-item"

for v in SERVER EMAIL PASSWORD ACCOUNT_TOTP_SEED FOLDER UNIQUE_NAME UNIQUE_PASSWORD \
    UNIQUE_TOTP_SEED UNIQUE_URI DUP_NAME DUP_USER_A DUP_USER_B; do
  eval "[ -n \"\${TYR_ACC_$v:-}\" ]" || { echo "missing TYR_ACC_$v" >&2; exit 1; }
done

TMP=$(mktemp -d)
AGENT_PID=
cleanup() {
  [ -z "$AGENT_PID" ] || kill "$AGENT_PID" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

TYR_AGENT_SOCK=$TMP/agent.sock
# Every vault command reads the state (#36): a per-run directory keeps the user's own untouched.
XDG_STATE_HOME=$TMP/state
mkdir -m 700 "$XDG_STATE_HOME"
export TYR_AGENT_SOCK XDG_STATE_HOME
echo "${TYR_ACC_TOTP_LAST_STEP:-0}" > "$TMP/last_step"
STEP=
IN=/dev/null

step() { STEP=$1; echo "== $1"; }
fail() { echo "FAIL [$STEP]: $*" >&2; exit 1; }

# feed LINE...: the stdin of the next `expect`, one argument per line.
feed() {
  : > "$TMP/in"
  for l in "$@"; do printf '%s\n' "$l" >> "$TMP/in"; done
  IN=$TMP/in
}

# expect CODE CMD...: run CMD with the fed stdin, assert its exit code, keep stdout in $TMP/out and
# stderr in $TMP/err. No step may leak the master password to stderr (TM-LEAK-6).
expect() {
  want=$1; shift
  rc=0
  "$@" < "$IN" > "$TMP/out" 2> "$TMP/err" || rc=$?
  IN=/dev/null
  [ "$rc" -eq "$want" ] || fail "$* exited $rc, wanted $want: $(cat "$TMP/err")"
  if grep -qF -- "$TYR_ACC_PASSWORD" "$TMP/err"; then fail "master password on stderr"; fi
}

# valid DEF FILE: validate FILE against the $defs entry DEF of the schema.
valid() {
  jq --arg d "$1" '. + {"$ref": ("#/$defs/" + $d)}' "$SCHEMA" > "$TMP/schema.json"
  check-jsonschema --schemafile "$TMP/schema.json" "$2" > /dev/null \
    || fail "$2 does not validate against \$defs/$1"
}

# A code the server has not seen: wait for a 30-second step newer than the last one used.
account_code() {
  last=$(cat "$TMP/last_step")
  now=$(( $(date +%s) / 30 ))
  while [ "$now" -le "$last" ]; do
    sleep 1
    now=$(( $(date +%s) / 30 ))
  done
  echo "$now" > "$TMP/last_step"
  oathtool --totp -b "$TYR_ACC_ACCOUNT_TOTP_SEED"
}
login_args="--server $TYR_ACC_SERVER --email $TYR_ACC_EMAIL --password-stdin"

step "1 agent absent"
expect 0 "$TYR" vault status --json
jq -e '.agent == "unreachable" and .state == null' "$TMP/out" > /dev/null || fail "status json"
valid vault_status "$TMP/out"
# The agent is absent, so the server never sees this code: it does not count as used.
feed "$TYR_ACC_PASSWORD" "$(oathtool --totp -b "$TYR_ACC_ACCOUNT_TOTP_SEED")"
# shellcheck disable=SC2086
expect 11 "$TYR" auth login $login_args
grep -q 'tyr-agent' "$TMP/err" || fail "message does not name tyr-agent"

step "2 start the agent, log in"
"$AGENT" > "$TMP/agent.log" 2>&1 &
AGENT_PID=$!
n=0
while [ ! -S "$TYR_AGENT_SOCK" ]; do
  n=$((n + 1)); [ "$n" -le 50 ] || fail "agent did not create its socket"
  sleep 0.1
done
feed "wrong-$TYR_ACC_PASSWORD" "$(account_code)"
# shellcheck disable=SC2086
expect 5 "$TYR" auth login $login_args
feed "$TYR_ACC_PASSWORD" "$(account_code)"
# shellcheck disable=SC2086
expect 0 "$TYR" auth login $login_args --json
valid auth_login "$TMP/out"
expect 0 "$TYR" auth status --json
jq -e --arg s "$TYR_ACC_SERVER" --arg e "$TYR_ACC_EMAIL" \
  '.logged_in == true and .server == $s and .email == $e' "$TMP/out" > /dev/null || fail "auth status"
valid auth_status "$TMP/out"
expect 0 "$TYR" vault status --json
jq -e '.agent == "reachable" and .state == "unlocked"' "$TMP/out" > /dev/null || fail "vault status"
valid vault_status "$TMP/out"

step "3 lock and unlock"
expect 0 "$TYR" vault lock --json
valid vault_lock "$TMP/out"
expect 4 "$TYR" item get "$TYR_ACC_UNIQUE_NAME" --no-prompt
feed "wrong-$TYR_ACC_PASSWORD"
expect 5 "$TYR" vault unlock --password-stdin
feed "$TYR_ACC_PASSWORD"
expect 0 "$TYR" vault unlock --password-stdin --json
valid vault_unlock "$TMP/out"
expect 0 "$TYR" vault lock
expect 10 "$TYR" vault unlock --no-prompt
# A new session has no controlling terminal, so this is the real non-TTY case.
if command -v setsid > /dev/null 2>&1; then
  expect 10 setsid -w "$TYR" vault unlock
fi
feed "$TYR_ACC_PASSWORD"
expect 0 "$TYR" vault unlock --password-stdin

step "4 sync"
expect 0 "$TYR" vault sync --json
jq -e '.items == 3 and .folders == 1' "$TMP/out" > /dev/null || fail "sync counts"
valid vault_sync "$TMP/out"

step "5 list"
expect 0 "$TYR" item list --json
valid item_list "$TMP/out"
jq -e --arg u "$TYR_ACC_UNIQUE_NAME" --arg d "$TYR_ACC_DUP_NAME" \
  'length == 3 and ([.[].name] | sort) == ([$u, $d, $d] | sort)' "$TMP/out" > /dev/null \
  || fail "item list does not hold the fixture"
expect 0 "$TYR" folder list --json
valid folder_list "$TMP/out"
jq -e --arg f "$TYR_ACC_FOLDER" 'length == 1 and .[0].name == $f' "$TMP/out" > /dev/null \
  || fail "folder list"
expect 0 "$TYR" item list --name "$MISSING_NAME" --json
jq -e '. == []' "$TMP/out" > /dev/null || fail "empty list is not []"

step "6 get"
# The captured stdout is a file, not a terminal: a single value has no trailing newline (#38).
expect 0 "$TYR" item get "$TYR_ACC_UNIQUE_NAME" --field password
printf '%s' "$TYR_ACC_UNIQUE_PASSWORD" | cmp -s - "$TMP/out" || fail "--field password output"
expect 0 "$TYR" item get "$TYR_ACC_UNIQUE_NAME" --field password --newline
printf '%s\n' "$TYR_ACC_UNIQUE_PASSWORD" | cmp -s - "$TMP/out" || fail "--newline output"
expect 0 "$TYR" item get "$TYR_ACC_UNIQUE_NAME" --field password --no-newline
printf '%s' "$TYR_ACC_UNIQUE_PASSWORD" | cmp -s - "$TMP/out" || fail "--no-newline output"
expect 0 "$TYR" item get "$TYR_ACC_UNIQUE_NAME"
if grep -qF -- "$TYR_ACC_UNIQUE_PASSWORD" "$TMP/out"; then fail "human output shows the password"; fi
expect 0 "$TYR" item get "$TYR_ACC_UNIQUE_NAME" --json
valid item_get "$TMP/out"
jq -e --arg p "$TYR_ACC_UNIQUE_PASSWORD" '.password == $p and .has_totp == true' "$TMP/out" \
  > /dev/null || fail "item get json"

step "7 totp"
ok=0
for _ in 1 2; do
  expect 0 "$TYR" item totp "$TYR_ACC_UNIQUE_NAME"
  # $(...) drops the newline of the expected code; the pipe output has none, so they are equal.
  if [ "$(cat "$TMP/out")" = "$(oathtool --totp -b "$TYR_ACC_UNIQUE_TOTP_SEED")" ] \
      && [ "$(wc -l < "$TMP/out")" -eq 0 ]; then
    ok=1; break
  fi
  sleep 1 # a period boundary may fall between the two computations
done
[ "$ok" -eq 1 ] || fail "item totp differs from oathtool"
expect 0 "$TYR" item totp "$TYR_ACC_UNIQUE_NAME" --newline
[ "$(wc -l < "$TMP/out")" -eq 1 ] || fail "item totp --newline has no newline"
expect 0 "$TYR" item totp "$TYR_ACC_UNIQUE_NAME" --json
valid item_totp "$TMP/out"

step "8 selection and absent fields"
expect 8 "$TYR" item get "$MISSING_NAME"
expect 8 "$TYR" item get "$MISSING_NAME" --json
valid error "$TMP/err"
expect 9 "$TYR" item get "$TYR_ACC_DUP_NAME" --json
valid error "$TMP/err"
jq -e '.error.candidates | length == 2' "$TMP/err" > /dev/null || fail "ambiguity candidates"
[ ! -s "$TMP/out" ] || fail "stdout not empty on error"
expect 0 "$TYR" item get "$TYR_ACC_DUP_NAME" --username "$TYR_ACC_DUP_USER_A" --json
valid item_get "$TMP/out"
expect 13 "$TYR" item totp "$TYR_ACC_DUP_NAME" --username "$TYR_ACC_DUP_USER_A"

step "8b selection by URL"
# The unique item's URI has the exact rule: only the very URL selects it (#47).
expect 0 "$TYR" item get "$TYR_ACC_UNIQUE_URI" --field name
printf '%s' "$TYR_ACC_UNIQUE_NAME" | cmp -s - "$TMP/out" || fail "item get by URL"
expect 0 "$TYR" item get "$TYR_ACC_UNIQUE_NAME" --uri "$TYR_ACC_UNIQUE_URI" --field name
printf '%s' "$TYR_ACC_UNIQUE_NAME" | cmp -s - "$TMP/out" || fail "item get --uri"
expect 8 "$TYR" item get "$TYR_ACC_UNIQUE_URI/other" --json
valid error "$TMP/err"
expect 0 "$TYR" item list --uri "$TYR_ACC_UNIQUE_URI" --json
valid item_list "$TMP/out"
jq -e --arg u "$TYR_ACC_UNIQUE_NAME" 'length == 1 and .[0].name == $u' "$TMP/out" > /dev/null \
  || fail "item list --uri"
expect 0 "$TYR" item totp "$TYR_ACC_UNIQUE_URI" --json
valid item_totp "$TMP/out"

step "9 logout"
expect 0 "$TYR" auth logout --json
valid auth_logout "$TMP/out"
expect 3 "$TYR" item list

echo "PASS"
