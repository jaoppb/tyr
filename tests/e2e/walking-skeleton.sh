#!/bin/sh
# Walking skeleton, end to end with the real binaries: `tyr vault status` before and after the
# agent starts, the --json output validated against docs/architecture/cli-output.schema.json,
# and a clean SIGTERM shutdown.
#
# Run from `just rust-test` after `cargo build`. Tools: check-jsonschema.
#
# Environment:
#   TYR_BIN        tyr binary (default: target/debug/tyr)
#   TYR_AGENT_BIN  tyr-agent binary (default: target/debug/tyr-agent)
#
# Exit 0 when every assertion held; otherwise 1 with the failed step on stderr.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
TYR=${TYR_BIN:-$ROOT/target/debug/tyr}
AGENT=${TYR_AGENT_BIN:-$ROOT/target/debug/tyr-agent}
SCHEMA=$ROOT/docs/architecture/cli-output.schema.json

TMP=$(mktemp -d)
chmod 700 "$TMP"
AGENT_PID=
cleanup() {
  [ -z "$AGENT_PID" ] || kill "$AGENT_PID" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

TYR_AGENT_SOCK=$TMP/agent.sock
export TYR_AGENT_SOCK
# `vault status` reads the state directory: never the developer's own.
XDG_STATE_HOME=$TMP/state
export XDG_STATE_HOME
# The agent and the CLI read a configuration file: none of the user's.
XDG_CONFIG_HOME=$TMP/config
export XDG_CONFIG_HOME
# The default log level of both binaries must not depend on the caller's environment.
unset TYR_LOG

STEP=
step() { STEP=$1; echo "== $1"; }
fail() { echo "FAIL [$STEP]: $*" >&2; exit 1; }

# expect CODE CMD...: run CMD, assert its exit code, keep stdout in $TMP/out and stderr in $TMP/err.
expect() {
  want=$1; shift
  rc=0
  "$@" > "$TMP/out" 2> "$TMP/err" || rc=$?
  [ "$rc" -eq "$want" ] || fail "$* exited $rc, wanted $want: $(cat "$TMP/err")"
}

# valid DEF FILE: validate FILE against the $defs entry DEF of the schema.
valid() {
  # shellcheck disable=SC2016
  printf '{"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": "%s#/$defs/%s"}\n' \
    "file://$SCHEMA" "$1" > "$TMP/schema.json"
  check-jsonschema --schemafile "$TMP/schema.json" "$2" > /dev/null \
    || fail "$2 does not validate against \$defs/$1"
}

step "1 agent absent"
expect 11 "$TYR" vault status --json
[ ! -s "$TMP/out" ] || fail "stdout must stay empty on an error"
grep -qF '"code":"agent_unavailable"' "$TMP/err" || fail "expected agent_unavailable: $(cat "$TMP/err")"
valid error "$TMP/err"

step "2 start the agent"
"$AGENT" > "$TMP/agent.log" 2>&1 &
AGENT_PID=$!
n=0
while [ ! -S "$TYR_AGENT_SOCK" ]; do
  n=$((n + 1)); [ "$n" -le 100 ] || fail "agent did not create its socket: $(cat "$TMP/agent.log")"
  sleep 0.1
done

step "3 agent reachable and locked"
expect 0 "$TYR" vault status --json
grep -qF '"state":"locked"' "$TMP/out" || fail "expected locked: $(cat "$TMP/out")"
grep -qF '"idle_timeout_secs":900' "$TMP/out" || fail "expected 900: $(cat "$TMP/out")"
grep -qF '"background_sync":' "$TMP/out" || fail "expected background_sync: $(cat "$TMP/out")"
grep -qF '"notifications":"off"' "$TMP/out" || fail "expected notifications off: $(cat "$TMP/out")"
valid vault_status "$TMP/out"

step "3b lock on the running agent, unlock with no account"
expect 0 "$TYR" vault lock --json
grep -qF '"state":"locked"' "$TMP/out" || fail "expected locked: $(cat "$TMP/out")"
valid vault_lock "$TMP/out"
expect 3 "$TYR" vault unlock --no-prompt --json
[ ! -s "$TMP/out" ] || fail "stdout must stay empty on an error"
grep -qF '"code":"not_logged_in"' "$TMP/err" || fail "expected not_logged_in: $(cat "$TMP/err")"

step "3c read commands with no account, agent running"
for noun in item folder; do
  expect 3 "$TYR" "$noun" list --no-prompt --json
  [ ! -s "$TMP/out" ] || fail "stdout must stay empty on an error"
  grep -qF '"code":"not_logged_in"' "$TMP/err" || fail "expected not_logged_in: $(cat "$TMP/err")"
  valid error "$TMP/err"
done
for sub in get totp; do
  expect 3 "$TYR" item "$sub" x --no-prompt --json
  [ ! -s "$TMP/out" ] || fail "stdout must stay empty on an error"
  grep -qF '"code":"not_logged_in"' "$TMP/err" || fail "expected not_logged_in: $(cat "$TMP/err")"
  valid error "$TMP/err"
done

step "4 usage error under --json"
expect 2 "$TYR" --json vault bogus
[ ! -s "$TMP/out" ] || fail "stdout must stay empty on an error"
grep -qF '"code":"usage"' "$TMP/err" || fail "expected a usage error document: $(cat "$TMP/err")"
valid error "$TMP/err"

step "5 SIGTERM stops the agent and removes the socket"
kill -TERM "$AGENT_PID"
rc=0
wait "$AGENT_PID" || rc=$?
AGENT_PID=
[ "$rc" -eq 0 ] || fail "agent exited $rc after SIGTERM"
[ ! -e "$TYR_AGENT_SOCK" ] || fail "the socket file is still there"

step "6 agent absent again"
for command in "vault status" "auth status" "vault sync" "auth logout" "vault lock"; do
  # shellcheck disable=SC2086
  expect 11 "$TYR" $command --json
  grep -qF '"code":"agent_unavailable"' "$TMP/err" || fail "expected agent_unavailable: $(cat "$TMP/err")"
done
# What needs no account needs no agent either.
expect 0 "$TYR" password generate
expect 0 "$TYR" config path
expect 0 "$TYR" --help
expect 0 "$TYR" --version

step "7 read commands with no account, agent absent"
# The agent decides what a read finds, so with none the state is never looked at.
for command in "item list" "folder list" "item get x" "item totp x"; do
  # shellcheck disable=SC2086
  expect 11 "$TYR" $command --no-prompt --json
  [ ! -s "$TMP/out" ] || fail "stdout must stay empty on an error"
  grep -qF '"code":"agent_unavailable"' "$TMP/err" || fail "expected agent_unavailable: $(cat "$TMP/err")"
  valid error "$TMP/err"
done

echo "walking skeleton: ok"
