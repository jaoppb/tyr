#!/bin/sh
# tyr acceptance scenario: login -> unlock -> sync -> list -> get -> totp (v0.1.0), then the write
# pass (v0.3.0, #140): folders and login items written by tyr and read back by another client.
# It also reads a cipher stored as one blob, and trashes, restores and purges it (#177), and ends
# with the background pass (v0.4.0, #199): another client's changes reach tyr with no `vault sync`,
# by notification, after a restart and by the periodic sync. It then signs a second account in as
# the profile `work` and proves the two profiles independent.
# Specified in docs/architecture/cli-surface.md section 10. CI runs it through tests/live/run.sh
# (`just acceptance`, #39) against a throwaway Vaultwarden, once per account.
#
# Run it once per account: once against a PBKDF2 account, once against an Argon2id account.
# The no-terminal case of step 3 uses `setsid -w` and is skipped where setsid is absent.
#
# Tools: tyr, tyr-agent, jq, oathtool, check-jsonschema, libfaketime (Linux), and python3 with the
# modules of tests/live/seed.py for the other client.
#
# Fixture (synthetic values only, TM-LEAK-7). One vaultwarden account with TOTP as its second
# factor, one folder, and five login items:
#   unique  one item with a unique name, the fixture password, a TOTP seed, in the folder
#   dup-a   one item named TYR_ACC_DUP_NAME with username TYR_ACC_DUP_USER_A, no TOTP seed
#   dup-b   one item named TYR_ACC_DUP_NAME with username TYR_ACC_DUP_USER_B, no TOTP seed
#   rich    one item with custom fields, a password history entry, favorite and reprompt
#   blob    one item stored as one encrypted blob, with a username, a password, a TOTP seed, notes
#           and two URIs (the first with the exact match rule), in the folder
#
# Environment (all required unless a default is shown):
#   TYR_ACC_SERVER            vaultwarden base URL
#   TYR_ACC_EMAIL             account email
#   TYR_ACC_PASSWORD          master password
#   TYR_ACC_ACCOUNT_TOTP_SEED base32 seed of the account's second factor
#   TYR_ACC_SECOND_EMAIL      email of a second account, the profile `work`
#   TYR_ACC_SECOND_PASSWORD   its master password
#   TYR_ACC_SECOND_TOTP_SEED  base32 seed of its second factor
#   TYR_ACC_SECOND_TOTP_LAST_STEP  as TYR_ACC_TOTP_LAST_STEP, for that account (default: 0)
#   TYR_ACC_FOLDER            folder name
#   TYR_ACC_UNIQUE_NAME       name of the unique item
#   TYR_ACC_UNIQUE_PASSWORD   its password
#   TYR_ACC_UNIQUE_TOTP_SEED  base32 seed of its TOTP
#   TYR_ACC_UNIQUE_URI        its one URI, stored with the exact match rule
#   TYR_ACC_DUP_NAME          the shared name of dup-a and dup-b
#   TYR_ACC_DUP_USER_A        username of dup-a
#   TYR_ACC_DUP_USER_B        username of dup-b
#   TYR_ACC_RICH_NAME         name of the rich item
#   TYR_ACC_RICH_PASSWORD     its password
#   TYR_ACC_RICH_HISTORY_PASSWORD  the password of its history entry
#   TYR_ACC_RICH_FIELDS       its custom fields: a JSON array of type, name, value, linkedId
#   TYR_ACC_BLOB_NAME         name of the blob item
#   TYR_ACC_BLOB_USER         its username
#   TYR_ACC_BLOB_PASSWORD     its password
#   TYR_ACC_BLOB_TOTP_SEED    base32 seed of its TOTP
#   TYR_ACC_BLOB_NOTES        its notes
#   TYR_ACC_BLOB_URI          its first URI, stored with the exact match rule
#   TYR_ACC_BLOB_OTHER_URI    its second URI, stored with no match rule
#   TYR_ACC_OTHER_CLIENT      path of the other client (tests/live/other_client.py)
#   TYR_ACC_OLD_AGENT         path of the fake protocol 1 agent (tests/live/old_agent.py)
#   TYR_ACC_FAKETIME_LIB      path of libfaketimeMT.so.1 (the dev shell sets it); it is preloaded
#                             into tyr-agent to move its wall clock past the sync interval
#   TYR_ACC_TOTP_LAST_STEP    30-second step of the last account code already used at the server
#                             (default: 0); a login code is never reused, so the script waits for a
#                             newer step
#   TYR_BIN                   tyr binary (default: tyr)
#   TYR_AGENT_BIN             tyr-agent binary (default: tyr-agent), with tyr-agent-worker in its
#                             directory
#
# Exit 0 when every assertion held; otherwise 1 with the failed step on stderr.
# The jq programs are single-quoted on purpose, and the second account's variables are exported in
# a subshell only, for the other client.
# shellcheck disable=SC2016,SC2030,SC2031
set -eu

TYR=${TYR_BIN:-tyr}
AGENT=${TYR_AGENT_BIN:-tyr-agent}
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
SCHEMA=$HERE/cli-output.schema.json
MISSING_NAME="tyr-acc-no-such-item"

for v in SERVER EMAIL PASSWORD ACCOUNT_TOTP_SEED SECOND_EMAIL SECOND_PASSWORD SECOND_TOTP_SEED FOLDER UNIQUE_NAME UNIQUE_PASSWORD \
    UNIQUE_TOTP_SEED UNIQUE_URI DUP_NAME DUP_USER_A DUP_USER_B RICH_NAME RICH_PASSWORD \
    RICH_HISTORY_PASSWORD RICH_FIELDS BLOB_NAME BLOB_USER BLOB_PASSWORD BLOB_TOTP_SEED BLOB_NOTES \
    BLOB_URI BLOB_OTHER_URI OTHER_CLIENT OLD_AGENT FAKETIME_LIB; do
  eval "[ -n \"\${TYR_ACC_$v:-}\" ]" || { echo "missing TYR_ACC_$v" >&2; exit 1; }
done

TMP=$(mktemp -d)
AGENT_PID=
OLD_AGENT_PID=
cleanup() {
  [ -z "$AGENT_PID" ] || kill "$AGENT_PID" 2>/dev/null || true
  [ -z "$OLD_AGENT_PID" ] || kill "$OLD_AGENT_PID" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

TYR_AGENT_SOCK=$TMP/agent.sock
# Every vault command reads the state (#36): a per-run directory keeps the user's own untouched.
XDG_STATE_HOME=$TMP/state
mkdir -m 700 "$XDG_STATE_HOME"
# The agent and the CLI read a configuration file: none of the user's.
XDG_CONFIG_HOME=$TMP/config
export TYR_AGENT_SOCK XDG_STATE_HOME XDG_CONFIG_HOME
unset TYR_PROFILE
echo "${TYR_ACC_TOTP_LAST_STEP:-0}" > "$TMP/last_step"
mkdir -m 700 "$TMP/second"
echo "${TYR_ACC_SECOND_TOTP_LAST_STEP:-0}" > "$TMP/second/last_step"
STEP=
IN=/dev/null
export TYR_ACC_WORK="$TMP"

# Every item secret the script knows; none may reach stderr. `secret` adds one.
secret() { printf '%s\n' "$1" >> "$TMP/secrets"; }
secret "$TYR_ACC_PASSWORD"
secret "$TYR_ACC_SECOND_PASSWORD"
secret "$TYR_ACC_UNIQUE_PASSWORD"
secret "$TYR_ACC_UNIQUE_TOTP_SEED"
secret "$TYR_ACC_RICH_PASSWORD"
secret "$TYR_ACC_RICH_HISTORY_PASSWORD"
secret "$TYR_ACC_BLOB_PASSWORD"
secret "$TYR_ACC_BLOB_TOTP_SEED"
secret "$TYR_ACC_BLOB_NOTES"
secret "$(printf '%s' "$TYR_ACC_RICH_FIELDS" | jq -r '.[] | select(.type == 1).value')"

step() { STEP=$1; echo "== $1"; }
# The end of the agent's log goes with a failure, unless it holds a secret.
fail() {
  echo "FAIL [$STEP]: $*" >&2
  if [ -s "$TMP/agent.log" ] && ! grep -qF -f "$TMP/secrets" "$TMP/agent.log"; then
    tail -n 20 "$TMP/agent.log" >&2
  fi
  exit 1
}

# feed LINE...: the stdin of the next `expect`, one argument per line.
feed() {
  : > "$TMP/in"
  for l in "$@"; do printf '%s\n' "$l" >> "$TMP/in"; done
  IN=$TMP/in
}

# expect CODE CMD...: run CMD with the fed stdin, assert its exit code, keep stdout in $TMP/out and
# stderr in $TMP/err. No step may leak a secret to stderr (TM-LEAK-6); the whole stderr is checked
# again at the end, against the secrets learned later.
expect() {
  want=$1; shift
  rc=0
  "$@" < "$IN" > "$TMP/out" 2> "$TMP/err" || rc=$?
  IN=/dev/null
  [ "$rc" -eq "$want" ] || fail "$* exited $rc, wanted $want: $(cat "$TMP/err")"
  cat "$TMP/err" >> "$TMP/all_err"
  if grep -qF -f "$TMP/secrets" "$TMP/err"; then fail "a secret on stderr"; fi
}

other() { python3 -B "$TYR_ACC_OTHER_CLIENT" "$@" || fail "other client: $1"; }

# valid DEF FILE: validate FILE against the $defs entry DEF of the schema.
valid() {
  jq --arg d "$1" '. + {"$ref": ("#/$defs/" + $d)}' "$SCHEMA" > "$TMP/schema.json"
  check-jsonschema --schemafile "$TMP/schema.json" "$2" > /dev/null \
    || fail "$2 does not validate against \$defs/$1"
}

# step_after FILE: wait for a 30-second step newer than the one in FILE, and print it.
step_after() {
  last=$(cat "$1")
  now=$(( $(date +%s) / 30 ))
  while [ "$now" -le "$last" ]; do
    sleep 1
    now=$(( $(date +%s) / 30 ))
  done
  echo "$now"
}
# code_for SEED FILE: a code the server has not seen; FILE keeps the step of the last one used.
code_for() {
  step_after "$2" > "$TMP/step_now"
  cp "$TMP/step_now" "$2"
  oathtool --totp -b "$1"
}
account_code() { code_for "$TYR_ACC_ACCOUNT_TOTP_SEED" "$TMP/last_step"; }
# wait_for WHAT SECONDS CMD...: poll CMD until it succeeds; after SECONDS, fail and name WHAT.
wait_for() {
  what=$1; limit=$2; shift 2
  deadline=$(( $(date +%s) + limit ))
  until "$@"; do
    [ "$(date +%s)" -le "$deadline" ] \
      || fail "waited ${limit}s for $what; last vault status: $(cat "$TMP/status" 2>/dev/null)"
    sleep 0.5
  done
}

# start_agent [VAR=VALUE...]: start the agent with these variables and wait until it answers
# (cli-surface.md section 4). Its log is appended to, so that the last step checks every agent of
# the run.
answers() { "$TYR" vault status > /dev/null 2> "$TMP/err"; }
start_agent() {
  env "$@" "$AGENT" >> "$TMP/agent.log" 2>&1 &
  AGENT_PID=$!
  wait_for "the agent to answer" 10 answers
}
gone() { ! kill -0 "$1" 2>/dev/null; }
stop_agent() {
  kill "$AGENT_PID"
  wait_for "the agent to stop" 10 gone "$AGENT_PID"
  wait "$AGENT_PID" 2>/dev/null || true
  AGENT_PID=
  rm -f "$TYR_AGENT_SOCK"
}

login_args="--server $TYR_ACC_SERVER --email $TYR_ACC_EMAIL --password-stdin"

step "1 agent absent"
expect 11 "$TYR" vault status --json
[ ! -s "$TMP/out" ] || fail "stdout must stay empty on an error"
# The agent is absent, so the server never sees this code: it does not count as used.
feed "$TYR_ACC_PASSWORD" "$(oathtool --totp -b "$TYR_ACC_ACCOUNT_TOTP_SEED")"
# shellcheck disable=SC2086
expect 11 "$TYR" auth login $login_args
grep -q 'tyr agent start' "$TMP/err" || fail "message does not name tyr agent start"
expect 11 "$TYR" vault sync

step "1b password generate, with no account and no agent"
# generated LENGTH CLASS...: $TMP/out holds LENGTH characters of the enabled classes only, each
# class at least min(3, floor(LENGTH / classes)) times (cli-surface.md 3.17).
generated() {
  length=$1; shift
  value=$(cat "$TMP/out")
  [ "${#value}" -eq "$length" ] || fail "generated length"
  min=$(( length / $# )); [ "$min" -le 3 ] || min=3
  rest=$value
  for class in "$@"; do
    count=$(printf '%s' "$value" | LC_ALL=C tr -cd "$class" | wc -c)
    [ "$count" -ge "$min" ] || fail "generated value has too few of $class"
    rest=$(printf '%s' "$rest" | LC_ALL=C tr -d "$class")
  done
  [ -z "$rest" ] || fail "generated value has a character of a disabled class"
}
expect 0 "$TYR" password generate
generated 20 'a-z' 'A-Z' '0-9' '!@#$%^&*'
expect 0 "$TYR" password generate --length 32 --no-uppercase --no-symbols
generated 32 'a-z' '0-9'
expect 0 "$TYR" password generate --length 12 --no-lowercase --no-digits
generated 12 'A-Z' '!@#$%^&*'
expect 0 "$TYR" password generate --json
valid password_generate "$TMP/out"
# Some words hold a hyphen, so the count needs another separator.
expect 0 "$TYR" password generate --passphrase --separator ' '
[ "$(wc -w < "$TMP/out")" -eq 6 ] || fail "default word count"
expect 0 "$TYR" password generate --passphrase --words 4 --separator ' '
[ "$(wc -w < "$TMP/out")" -eq 4 ] || fail "--words count"

step "2 start the agent, log in"
start_agent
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
jq -e '.state == "unlocked" and .background_sync.state == "on" and (.notifications == "connecting" or .notifications == "connected") and (has("agent") | not)' \
  "$TMP/out" > /dev/null || fail "vault status"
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
jq -e '.items == 5 and .folders == 1' "$TMP/out" > /dev/null || fail "sync counts"
valid vault_sync "$TMP/out"

step "5 list"
expect 0 "$TYR" item list --json
valid item_list "$TMP/out"
jq -e --arg u "$TYR_ACC_UNIQUE_NAME" --arg d "$TYR_ACC_DUP_NAME" --arg r "$TYR_ACC_RICH_NAME" \
  --arg b "$TYR_ACC_BLOB_NAME" \
  'length == 5 and ([.[].name] | sort) == ([$u, $d, $d, $r, $b] | sort)' "$TMP/out" > /dev/null \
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

step "8c a cipher stored as one blob"
# blob_field FIELD VALUE: `item get --field FIELD` of the blob item prints exactly VALUE.
blob_field() {
  expect 0 "$TYR" item get "$TYR_ACC_BLOB_NAME" --field "$1"
  printf '%s' "$2" | cmp -s - "$TMP/out" || fail "--field $1 of the blob item"
}
expect 0 "$TYR" item get "$TYR_ACC_BLOB_NAME" --json
valid item_get "$TMP/out"
BLOB_ID=$(jq -r .id "$TMP/out")
jq -e --arg n "$TYR_ACC_BLOB_NAME" --arg u "$TYR_ACC_BLOB_USER" --arg p "$TYR_ACC_BLOB_PASSWORD" \
  --arg notes "$TYR_ACC_BLOB_NOTES" --arg a "$TYR_ACC_BLOB_URI" --arg b "$TYR_ACC_BLOB_OTHER_URI" \
  --arg f "$TYR_ACC_FOLDER" \
  '.name == $n and .username == $u and .password == $p and .notes == $notes and .uris == [$a, $b]
    and .folder == $f and .has_totp' "$TMP/out" > /dev/null || fail "item get of the blob item"
expect 0 "$TYR" item list --name "$TYR_ACC_BLOB_NAME" --json
valid item_list "$TMP/out"
jq -e --arg id "$BLOB_ID" --arg u "$TYR_ACC_BLOB_USER" --arg f "$TYR_ACC_FOLDER" \
  'length == 1 and .[0].id == $id and .[0].username == $u and .[0].folder == $f' "$TMP/out" \
  > /dev/null || fail "item list of the blob item"
blob_field id "$BLOB_ID"
blob_field name "$TYR_ACC_BLOB_NAME"
blob_field username "$TYR_ACC_BLOB_USER"
blob_field password "$TYR_ACC_BLOB_PASSWORD"
blob_field uri "$TYR_ACC_BLOB_URI"
blob_field notes "$TYR_ACC_BLOB_NOTES"
blob_field folder "$TYR_ACC_FOLDER"
expect 0 "$TYR" item get "$TYR_ACC_BLOB_NAME"
if grep -qF -- "$TYR_ACC_BLOB_PASSWORD" "$TMP/out"; then fail "human output shows the password"; fi
for line in "name: $TYR_ACC_BLOB_NAME" "username: $TYR_ACC_BLOB_USER" "password: ********" \
    "uri: $TYR_ACC_BLOB_URI" "uri: $TYR_ACC_BLOB_OTHER_URI" "folder: $TYR_ACC_FOLDER" "totp: yes" \
    "notes: $TYR_ACC_BLOB_NOTES"; do
  grep -qxF -- "$line" "$TMP/out" || fail "human output of the blob item lacks ${line%%:*}"
done
ok=0
for _ in 1 2; do
  expect 0 "$TYR" item totp "$TYR_ACC_BLOB_NAME"
  if [ "$(cat "$TMP/out")" = "$(oathtool --totp -b "$TYR_ACC_BLOB_TOTP_SEED")" ]; then
    ok=1; break
  fi
  sleep 1
done
[ "$ok" -eq 1 ] || fail "item totp of the blob item differs from oathtool"
expect 0 "$TYR" item totp "$TYR_ACC_BLOB_NAME" --json
valid item_totp "$TMP/out"
for uri in "$TYR_ACC_BLOB_URI" "$TYR_ACC_BLOB_OTHER_URI"; do
  expect 0 "$TYR" item get "$uri" --field id
  printf '%s' "$BLOB_ID" | cmp -s - "$TMP/out" || fail "item get of the blob item by URL"
  expect 0 "$TYR" item list --uri "$uri" --json
  valid item_list "$TMP/out"
  jq -e --arg id "$BLOB_ID" 'length == 1 and .[0].id == $id' "$TMP/out" > /dev/null \
    || fail "item list --uri of the blob item"
done
# The first URI has the exact rule: nothing else under it selects the item.
expect 8 "$TYR" item get "$TYR_ACC_BLOB_URI/other"

# --- Write pass (#140) ---------------------------------------------------------------------------
# $TMP/expected.json is what the other client must find: folders (id -> name), items (id -> every
# value) and the ids that must be gone.
WRITE_START=$(date +%s)
echo '{"folders": {}, "items": {}, "absent": []}' > "$TMP/expected.json"

# want FILTER [JQ OPTIONS...]: change the expectations.
want() {
  filter=$1; shift
  jq "$@" "$filter" "$TMP/expected.json" > "$TMP/expected.new"
  mv "$TMP/expected.new" "$TMP/expected.json"
}
id_of() { jq -r .id "$TMP/out"; }

TYPED_PASSWORD='typed pw !"\ tyr-acc-1'
TYPED_SEED=JBSWY3DPEHPK3PXP
TYPED_NOTES='tyr-acc-notes first line'
EDIT_PASSWORD='edited-pw tyr-acc-2'
EDIT_SEED=KRSXG5CTMVRXEZLU
EDIT_NOTES='tyr-acc-notes edited'
JSON_PASSWORD='json-pw tyr-acc-3'
RICH_NEW_PASSWORD='rich-new-pw tyr-acc-4'
for s in "$TYPED_PASSWORD" "$TYPED_SEED" "$TYPED_NOTES" "$EDIT_PASSWORD" "$EDIT_SEED" \
    "$EDIT_NOTES" "$JSON_PASSWORD" "$RICH_NEW_PASSWORD"; do
  secret "$s"
done

step "9 folder create and rename"
expect 0 "$TYR" folder create tyr-acc-folder --json
valid folder_create "$TMP/out"
FOLDER_ID=$(id_of)
expect 0 "$TYR" folder rename tyr-acc-folder tyr-acc-folder-renamed --json
valid folder_rename "$TMP/out"
want '.folders[$id] = "tyr-acc-folder-renamed"' --arg id "$FOLDER_ID"

step "10 item create"
feed "$TYPED_PASSWORD" "$TYPED_SEED" "$TYPED_NOTES"
expect 0 "$TYR" item create --name tyr-acc-typed --username typed-user \
  --uri https://typed.example.invalid/ --folder tyr-acc-folder-renamed \
  --password-stdin --totp-stdin --notes-stdin --json
valid item_create "$TMP/out"
TYPED_ID=$(id_of)
expect 0 "$TYR" item create --name tyr-acc-generated --generate --json
valid item_create "$TMP/out"
GENERATED_ID=$(id_of)
printf '{"name":"tyr-acc-json","username":"json-user","password":"%s","uris":[{"uri":"https://json.example.invalid/start","match":"starts_with"}]}' \
  "$JSON_PASSWORD" > "$TMP/create.json"
IN=$TMP/create.json
expect 0 "$TYR" item create --stdin-json --json
valid item_create "$TMP/out"
JSON_ID=$(id_of)

expect 0 "$TYR" item get "$TYPED_ID" --json
valid item_get "$TMP/out"
jq -e --arg p "$TYPED_PASSWORD" --arg n "$TYPED_NOTES" \
  '.name == "tyr-acc-typed" and .username == "typed-user" and .password == $p and .notes == $n
    and .folder == "tyr-acc-folder-renamed" and .has_totp' "$TMP/out" > /dev/null \
  || fail "item get of the typed item"
expect 0 "$TYR" item get "$GENERATED_ID" --json
valid item_get "$TMP/out"
GENERATED_PASSWORD=$(jq -r .password "$TMP/out")
[ "${#GENERATED_PASSWORD}" -eq 20 ] || fail "generated password length"
secret "$GENERATED_PASSWORD"

step "11 the other client reads what was created"
want '.items[$id] = {name: "tyr-acc-typed", username: "typed-user", password: $p, totp: $t,
    notes: $n, uris: [["https://typed.example.invalid/", null]], folder: $f, trashed: false}' \
  --arg id "$TYPED_ID" --arg p "$TYPED_PASSWORD" --arg t "$TYPED_SEED" --arg n "$TYPED_NOTES" \
  --arg f "$FOLDER_ID"
want '.items[$id] = {name: "tyr-acc-generated", username: null, password: $p, totp: null,
    notes: null, uris: [], folder: null, trashed: false}' \
  --arg id "$GENERATED_ID" --arg p "$GENERATED_PASSWORD"
want '.items[$id] = {name: "tyr-acc-json", username: "json-user", password: $p, totp: null,
    notes: null, uris: [["https://json.example.invalid/start", 2]], folder: null,
    trashed: false}' \
  --arg id "$JSON_ID" --arg p "$JSON_PASSWORD"
other verify "$TMP/expected.json"

step "12 item edit"
# edited ARGS...: one `item edit` that changed the item.
edited() {
  expect 0 "$TYR" item edit "$@" --json
  valid item_edit "$TMP/out"
  jq -e '.changed' "$TMP/out" > /dev/null || fail "item edit changed nothing"
}
# Every field set once. The generated item gets a folder, a username and the rest.
feed "$EDIT_PASSWORD" "$EDIT_SEED" "$EDIT_NOTES"
edited "$GENERATED_ID" --set-name tyr-acc-edited --set-username edited-user \
  --set-folder "$FOLDER_ID" --add-uri https://edited.example.invalid/ \
  --password-stdin --totp-stdin --notes-stdin
want '.items[$id] = {name: "tyr-acc-edited", username: "edited-user", password: $p, totp: $t,
    notes: $n, uris: [["https://edited.example.invalid/", null]], folder: $f, trashed: false}' \
  --arg id "$GENERATED_ID" --arg p "$EDIT_PASSWORD" --arg t "$EDIT_SEED" --arg n "$EDIT_NOTES" \
  --arg f "$FOLDER_ID"
other verify "$TMP/expected.json"
edited "$GENERATED_ID" --generate
expect 0 "$TYR" item get "$GENERATED_ID" --json
REGENERATED=$(jq -r .password "$TMP/out")
[ "${#REGENERATED}" -eq 20 ] && [ "$REGENERATED" != "$EDIT_PASSWORD" ] || fail "item edit --generate"
secret "$REGENERATED"
want '.items[$id].password = $p' --arg id "$GENERATED_ID" --arg p "$REGENERATED"
other verify "$TMP/expected.json"
edited "$GENERATED_ID" --clear-username --clear-password --clear-totp --clear-notes \
  --clear-folder --clear-uris
want '.items[$id] += {username: null, password: null, totp: null, notes: null, uris: [],
    folder: null}' --arg id "$GENERATED_ID"
other verify "$TMP/expected.json"
printf '{"username":"json-edited","add_uris":[{"uri":"https://added.example.invalid/","match":"host"}]}' \
  > "$TMP/edit.json"
IN=$TMP/edit.json
edited "$JSON_ID" --stdin-json
want '.items[$id].username = "json-edited"
    | .items[$id].uris += [["https://added.example.invalid/", 1]]' --arg id "$JSON_ID"
other verify "$TMP/expected.json"

step "13 round trip of the rich item"
expect 0 "$TYR" item get "$TYR_ACC_RICH_NAME" --json
RICH_ID=$(id_of)
other snapshot "$RICH_ID" "$TMP/rich.json"
feed "$RICH_NEW_PASSWORD"
edited "$TYR_ACC_RICH_NAME" --password-stdin
(
  export TYR_ACC_RICH_NEW_PASSWORD="$RICH_NEW_PASSWORD"
  other roundtrip "$RICH_ID" "$TMP/rich.json"
)

step "14 conflict"
other change "$TYPED_ID" tyr-acc-changed-elsewhere
other snapshot "$TYPED_ID" "$TMP/changed.json"
want '.items[$id].name = "tyr-acc-changed-elsewhere"' --arg id "$TYPED_ID"
expect 20 "$TYR" item edit "$TYPED_ID" --set-username after-conflict --json
valid error "$TMP/err"
jq -e '.error.code == "write_rejected"' "$TMP/err" > /dev/null || fail "conflict error code"
[ ! -s "$TMP/out" ] || fail "stdout not empty on error"
other same "$TYPED_ID" "$TMP/changed.json"
expect 0 "$TYR" vault sync
edited "$TYPED_ID" --set-username after-conflict
want '.items[$id].username = "after-conflict"' --arg id "$TYPED_ID"
other verify "$TMP/expected.json"

step "15 delete, trash and restore"
# listed FILE_FLAG ID COUNT: how often ID is in `item list`, with `--trash` or without.
listed() {
  # shellcheck disable=SC2086
  expect 0 "$TYR" item list $1 --json
  valid item_list "$TMP/out"
  jq -e --arg id "$2" --argjson n "$3" '[.[] | select(.id == $id)] | length == $n' "$TMP/out" \
    > /dev/null || fail "item list $1"
}
# deleted PERMANENT ARGS...: one `item delete`.
deleted() {
  permanent=$1; shift
  expect 0 "$TYR" item delete "$@" --json
  valid item_delete "$TMP/out"
  jq -e --argjson p "$permanent" '.permanent == $p' "$TMP/out" > /dev/null || fail "item delete"
}
deleted false tyr-acc-changed-elsewhere
listed --trash "$TYPED_ID" 1
listed "" "$TYPED_ID" 0
want '.items[$id].trashed = true' --arg id "$TYPED_ID"
other verify "$TMP/expected.json"
expect 0 "$TYR" item restore "$TYPED_ID" --json
valid item_restore "$TMP/out"
listed --trash "$TYPED_ID" 0
listed "" "$TYPED_ID" 1
want '.items[$id].trashed = false' --arg id "$TYPED_ID"
other verify "$TMP/expected.json"
# For good, from the vault (by name) and from the trash (by ID, the only way).
deleted true tyr-acc-json --permanent
deleted false "$GENERATED_ID"
deleted true "$GENERATED_ID" --permanent
listed --trash "$GENERATED_ID" 0
listed "" "$JSON_ID" 0
want 'del(.items[$a], .items[$b]) | .absent += [$a, $b]' --arg a "$JSON_ID" --arg b "$GENERATED_ID"
other verify "$TMP/expected.json"

step "15b a blob item: edit refused, trash, restore, purge"
other snapshot "$BLOB_ID" "$TMP/blob.json"
# refused ARGS...: `item edit` of the blob item is read_only_format.
refused() {
  expect 19 "$TYR" item edit "$BLOB_ID" "$@" --json
  valid error "$TMP/err"
  jq -e '.error.code == "read_only_format"' "$TMP/err" > /dev/null || fail "blob edit error code"
  [ ! -s "$TMP/out" ] || fail "stdout not empty on error"
  other same "$BLOB_ID" "$TMP/blob.json"
}
refused --set-username edited-blob-user
refused --set-folder "$FOLDER_ID"
deleted false "$TYR_ACC_BLOB_NAME"
listed --trash "$BLOB_ID" 1
listed "" "$BLOB_ID" 0
other kept "$BLOB_ID" "$TMP/blob.json" trashed
expect 0 "$TYR" item restore "$BLOB_ID" --json
valid item_restore "$TMP/out"
listed --trash "$BLOB_ID" 0
listed "" "$BLOB_ID" 1
other kept "$BLOB_ID" "$TMP/blob.json" live
blob_field password "$TYR_ACC_BLOB_PASSWORD"
deleted true "$TYR_ACC_BLOB_NAME" --permanent
listed --trash "$BLOB_ID" 0
listed "" "$BLOB_ID" 0
want '.absent += [$id]' --arg id "$BLOB_ID"
other verify "$TMP/expected.json"

step "16 folder delete"
expect 0 "$TYR" folder delete tyr-acc-folder-renamed --json
valid folder_delete "$TMP/out"
want 'del(.folders[$f]) | .absent += [$f] | .items[$id].folder = null' \
  --arg f "$FOLDER_ID" --arg id "$TYPED_ID"
other verify "$TMP/expected.json"
expect 0 "$TYR" folder list --json
jq -e --arg id "$FOLDER_ID" 'all(.id != $id)' "$TMP/out" > /dev/null || fail "folder still listed"
echo "write pass: $(( $(date +%s) - WRITE_START )) s"

# --- Background pass (#199) ----------------------------------------------------------------------
# The agent is restarted with its own settings. Only `vault status`, `item list` and `item get`
# look for a change, and none of them syncs.
BACKGROUND_START=$(date +%s)
mkdir -m 700 "$XDG_CONFIG_HOME" "$XDG_CONFIG_HOME/tyr"
CONFIG=$XDG_CONFIG_HOME/tyr/config.toml

# status_is FILTER [JQ OPTIONS...]: whether `vault status --json` satisfies FILTER now.
status_is() {
  filter=$1; shift
  expect 0 "$TYR" vault status --json
  cp "$TMP/out" "$TMP/status"
  jq -e "$@" "$filter" "$TMP/status" > /dev/null
}
# last_success: the time of the last background sync that the last status_is saw.
last_success() { jq -r .background_sync.last_success "$TMP/status"; }
# shows ID NAME: whether `item get` and `item list` both show the item under NAME; with an empty
# NAME, whether neither shows it.
shows() {
  rc=0
  "$TYR" item get "$1" --field name > "$TMP/out" 2> "$TMP/err" || rc=$?
  cat "$TMP/err" >> "$TMP/all_err"
  if [ -n "$2" ]; then
    [ "$rc" -eq 0 ] && [ "$(cat "$TMP/out")" = "$2" ] || return 1
  else
    [ "$rc" -eq 8 ] || return 1
  fi
  expect 0 "$TYR" item list --json
  jq -e --arg id "$1" --arg n "$2" \
    '[.[] | select(.id == $id) | .name] == (if $n == "" then [] else [$n] end)' "$TMP/out" \
    > /dev/null
}
# synced_since TIME: a background sync succeeded after the one at TIME, the last sync is as new,
# and the channel is as CHANNEL says.
synced_since() {
  status_is '.background_sync.last_success != null and .background_sync.last_success > $t
      and .last_sync > $t and .notifications == $c' --arg t "$1" --arg c "$CHANNEL"
}
# arrived TIME ID NAME: synced_since TIME, and the item is shown as `shows ID NAME` says.
arrived() { synced_since "$1" && shows "$2" "$3"; }
# first_sync: the agent finished a background sync and the channel is as CHANNEL says.
first_sync() {
  status_is '.background_sync.last_success != null and .notifications == $c' --arg c "$CHANNEL"
}
# use PROFILE: the profile of the next commands, `default` or `work`, and of the next unlock.
PASSWORD_NOW=$TYR_ACC_PASSWORD
use() {
  if [ "$1" = default ]; then
    unset TYR_PROFILE
    PASSWORD_NOW=$TYR_ACC_PASSWORD
  else
    export TYR_PROFILE="$1"
    PASSWORD_NOW=$TYR_ACC_SECOND_PASSWORD
  fi
}
unlock() {
  feed "$PASSWORD_NOW"
  expect 0 "$TYR" vault unlock --password-stdin
}
# new_item NAME: the other client creates an item; ID gets its id.
new_item() { ID=$(other create "$1"); }

TYR_ACC_NEW_PASSWORD='other-client-pw tyr-acc-5'
export TYR_ACC_NEW_PASSWORD
secret "$TYR_ACC_NEW_PASSWORD"

# The other client signs in to the second account now, so that the code `tyr` needs for it in step
# 21 is already a new one.
second_other() {
  (
    export TYR_ACC_EMAIL="$TYR_ACC_SECOND_EMAIL" TYR_ACC_PASSWORD="$TYR_ACC_SECOND_PASSWORD"
    export TYR_ACC_ACCOUNT_TOTP_SEED="$TYR_ACC_SECOND_TOTP_SEED" TYR_ACC_WORK="$TMP/second"
    other "$@"
  )
}
echo '{"folders": {}, "items": {}, "absent": []}' > "$TMP/second/nothing.json"
second_other verify "$TMP/second/nothing.json"

step "17 sync by notification"
# The timer and its sync at start are off: the channel is the only thing that can sync. A change is
# due at most min_gap (10s, its floor) after the one before, plus the sync itself.
printf '[agent.sync]\nenabled = false\n[agent.notifications]\nmin_gap = "10s"\n' > "$CONFIG"
CHANNEL=connected
BOUND=30
stop_agent
start_agent
# The sync that follows the connection must be over before anything changes.
wait_for "the sync of the connection" "$BOUND" first_sync
jq -e '.state == "locked" and .background_sync.state == "off"' "$TMP/status" > /dev/null \
  || fail "vault status after the restart"
valid vault_status "$TMP/status"
unlock
status_is true
mark=$(last_success)
new_item tyr-acc-pushed
wait_for "the created item" "$BOUND" arrived "$mark" "$ID" tyr-acc-pushed
mark=$(last_success)
other change "$ID" tyr-acc-pushed-renamed
wait_for "the edited item" "$BOUND" arrived "$mark" "$ID" tyr-acc-pushed-renamed
mark=$(last_success)
other remove "$ID"
wait_for "the deletion" "$BOUND" arrived "$mark" "$ID" ""

step "17b a change made while locked"
expect 0 "$TYR" vault lock
status_is true
mark=$(last_success)
new_item tyr-acc-pushed-locked
wait_for "a sync while locked" "$BOUND" synced_since "$mark"
jq -e '.state == "locked"' "$TMP/status" > /dev/null || fail "the agent is not locked"
unlock
shows "$ID" tyr-acc-pushed-locked || fail "the change is not there after the unlock"

step "18 restart: locked, and synced before any unlock"
# The channel is off from here on. The agent runs under libfaketime: the file holds the offset of
# its wall clock, and its monotonic clock is left alone.
printf '[agent.notifications]\nenabled = false\n[agent.sync]\ninterval = "5m"\n' > "$CONFIG"
CHANNEL=off
stop_agent
new_item tyr-acc-while-stopped
echo +0 > "$TMP/clock"
start_agent LD_PRELOAD="$TYR_ACC_FAKETIME_LIB" FAKETIME_TIMESTAMP_FILE="$TMP/clock" \
  FAKETIME_NO_CACHE=1 FAKETIME_DONT_FAKE_MONOTONIC=1
wait_for "the sync at start" "$BOUND" first_sync
jq -e '.state == "locked" and .background_sync.state == "on"' "$TMP/status" > /dev/null \
  || fail "vault status after the restart"
expect 4 "$TYR" item get "$ID" --no-prompt
unlock
shows "$ID" tyr-acc-while-stopped || fail "the change made while stopped is not there"

step "19 sync by the timer"
status_is true
mark=$(last_success)
new_item tyr-acc-timed
# Nothing syncs before the interval is over.
shows "$ID" "" || fail "the item arrived before the interval"
# Past the interval and its jitter of at most 10 per cent (330s). The agent looks at the wall clock
# at least every 60s.
echo +360s > "$TMP/clock"
wait_for "the periodic sync" 90 arrived "$mark" "$ID" tyr-acc-timed
valid vault_status "$TMP/status"

step "20 an agent of another protocol version"
stop_agent
python3 -B "$TYR_ACC_OLD_AGENT" "$TYR_AGENT_SOCK" "$TMP/old-agent.log" &
OLD_AGENT_PID=$!
wait_for "the old agent's socket" 10 test -S "$TYR_AGENT_SOCK"
expect 12 "$TYR" vault status --json
[ ! -s "$TMP/out" ] || fail "stdout must stay empty on an error"
feed "$TYR_ACC_PASSWORD"
expect 12 "$TYR" vault unlock --password-stdin
expect 12 "$TYR" vault sync
both_logged() { [ "$(wc -l < "$TMP/old-agent.log")" -ge 3 ]; }
wait_for "the old agent's record" 10 both_logged
# Each connection carried the `hello` line and nothing else: no password reached it.
jq -es 'all(.[]; (.received | split("\n")) as $l
    | ($l | length) == 2 and $l[1] == "" and ($l[0] | fromjson | .type) == "hello")' \
  "$TMP/old-agent.log" > /dev/null || fail "the CLI sent more than hello to the old agent"
kill "$OLD_AGENT_PID"
wait "$OLD_AGENT_PID" 2>/dev/null || true
OLD_AGENT_PID=
rm -f "$TYR_AGENT_SOCK" "$CONFIG"
start_agent
echo "background pass: $(( $(date +%s) - BACKGROUND_START )) s"

# --- Two profiles (#199, #208) -------------------------------------------------------------------
TWO_START=$(date +%s)

step "21 two profiles"
# The channel is again the only thing that syncs.
printf '[agent.sync]\nenabled = false\n[agent.notifications]\nmin_gap = "10s"\n' > "$CONFIG"
CHANNEL=connected
stop_agent
start_agent
wait_for "the sync of the connection" "$BOUND" first_sync
unlock
code=$(code_for "$TYR_ACC_SECOND_TOTP_SEED" "$TMP/second/last_step")
feed "$TYR_ACC_SECOND_PASSWORD" "$code"
expect 0 "$TYR" --profile work auth login --server "$TYR_ACC_SERVER" \
  --email "$TYR_ACC_SECOND_EMAIL" --password-stdin --json
valid auth_login "$TMP/out"

# listed_profiles FILTER: `auth list --json` holds `default` and `work`, and FILTER is true of it.
listed_profiles() {
  expect 0 "$TYR" auth list --json
  valid auth_list "$TMP/out"
  jq -e --arg d "$TYR_ACC_EMAIL" --arg w "$TYR_ACC_SECOND_EMAIL" \
    "[.[] | [.profile, .email]] == [[\"default\", \$d], [\"work\", \$w]] and ($1)" "$TMP/out" \
    > /dev/null || fail "auth list: $(jq -c '[.[] | {profile, logged_in, state}]' "$TMP/out")"
}
listed_profiles 'all(.[]; .logged_in and .state == "unlocked")'
use work
wait_for "the sync of the connection of work" "$BOUND" first_sync

step "22 a change reaches only its profile"
# stays_at TIME: the profile in use starts no sync for longer than the gap and the debounce.
stays_at() {
  quiet_until=$(( $(date +%s) + 12 ))
  while [ "$(date +%s)" -le "$quiet_until" ]; do
    status_is '.background_sync.last_success == $t' --arg t "$1" \
      || fail "the other profile's change started a sync"
    sleep 0.5
  done
}
use default
status_is true
mark=$(last_success)
use work
status_is true
work_mark=$(last_success)
new_item tyr-acc-for-default
use default
wait_for "the item of default" "$BOUND" arrived "$mark" "$ID" tyr-acc-for-default
mark=$(last_success)
use work
stays_at "$work_mark"
shows "$ID" "" || fail "work shows the item of default"
ID=$(second_other create tyr-acc-for-work)
wait_for "the item of work" "$BOUND" arrived "$work_mark" "$ID" tyr-acc-for-work
use default
stays_at "$mark"
shows "$ID" "" || fail "default shows the item of work"

step "23 lock one profile, then both"
use work
expect 0 "$TYR" vault lock
expect 4 "$TYR" item get "$ID" --no-prompt
listed_profiles '[.[].state] == ["unlocked", "locked"]'
unlock
expect 0 "$TYR" vault lock --all --json
valid vault_lock "$TMP/out"
listed_profiles '[.[].state] == ["locked", "locked"]'

step "24 restart: both profiles come back, locked"
use default
unlock
use work
unlock
stop_agent
start_agent
listed_profiles 'all(.[]; .logged_in and .state == "locked")'
unlock
shows "$ID" tyr-acc-for-work || fail "work lost its item over the restart"
use default
unlock

step "25 sign out one profile, then all"
expect 0 "$TYR" auth logout --json
valid auth_logout "$TMP/out"
expect 3 "$TYR" item list
listed_profiles '[.[] | [.logged_in, .state]] == [[false, "locked"], [true, "unlocked"]]'
use work
shows "$ID" tyr-acc-for-work || fail "work is not as it was"
use default
feed "$TYR_ACC_PASSWORD" "$(account_code)"
# shellcheck disable=SC2086
expect 0 "$TYR" auth login $login_args
listed_profiles 'all(.[]; .logged_in and .state == "unlocked")'
# The next run of the script counts the items of the second account.
second_other remove "$ID"
expect 0 "$TYR" auth logout --all --json
valid auth_logout "$TMP/out"
listed_profiles 'all(.[]; .logged_in == false and .state == "locked")'
expect 3 "$TYR" item list
expect 3 "$TYR" --profile work item list
# The server refuses a code twice: the next run of the script may sign in to the second account.
step_after "$TMP/second/last_step" > /dev/null
echo "two profiles: $(( $(date +%s) - TWO_START )) s"

step "26 no secret on stderr or in the agent's log"
if grep -qF -f "$TMP/secrets" "$TMP/all_err" "$TMP/agent.log"; then
  fail "a secret on stderr or in the agent's log"
fi

echo "PASS"
