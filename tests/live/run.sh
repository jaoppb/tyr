#!/usr/bin/env bash
# The live contract test (#87): start a throwaway Vaultwarden, seed the two-account fixture, and
# drive the real `tyr` and `tyr-agent` binaries against it.
#
# Usage: tests/live/run.sh <image>      for example vaultwarden/server:1.38.0
#
# Environment:
#   CONTAINER_ENGINE  docker (default) or podman, taken from the host PATH
#   TYR_BIN           the tyr binary (default: target/debug/tyr)
#   TYR_AGENT_BIN     the tyr-agent binary (default: target/debug/tyr-agent), with
#                     tyr-agent-worker in its directory
#   LIVE_RESULT       when set, a file that gets one JSON object on every exit:
#                     image, server_version (null if unknown), outcome (pass, fail, infra) and
#                     step (the failed step, null on pass). Nothing else goes into it.
#
# After the driver, it runs docs/architecture/cli-acceptance.sh (#39) once per account, with the
# TYR_ACC_* variables taken from the seeder's fixture. Those values live only in this process's
# environment and in the 0600 fixture file in the scratch directory.
#
# The script does not build the binaries (`just live-contract` does).
#
# Exit codes (the scheduled workflow of #20 relies on them):
#   0  pass
#   1  contract failure: the seeder or the driver failed against a running server
#   3  infrastructure failure: no engine, a missing binary or tool, the pull failed, the container
#      did not start or did not answer in time
#
# Nothing secret is printed: the seeder and the driver print step names only. The container has no
# volume (its /data is a tmpfs), publishes on 127.0.0.1 only, and is removed on every exit, signals
# included, together with the scratch directory.
set -euo pipefail

# The fixed list of step names. contract.py reports one of the middle seven; `acceptance` is the acceptance scenario.
STEPS=(engine binaries pull start ready seed login-wrong-password login status sync items logout leak-check acceptance)

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH='' cd -- "$HERE/../.." && pwd)
TYR=${TYR_BIN:-$ROOT/target/debug/tyr}
TYR_AGENT=${TYR_AGENT_BIN:-$ROOT/target/debug/tyr-agent}
ENGINE=${CONTAINER_ENGINE:-docker}

IMAGE=${1:-}
OUTCOME=infra
STEP=
SERVER_VERSION=
CONTAINER=
SCRATCH=

write_result() {
  [[ -n ${LIVE_RESULT:-} ]] || return 0
  jq -n --arg image "$IMAGE" --arg version "$SERVER_VERSION" --arg outcome "$OUTCOME" \
    --arg step "$STEP" \
    '{image: $image,
      server_version: (if $version == "" then null else $version end),
      outcome: $outcome,
      step: (if $step == "" then null else $step end)}' > "$LIVE_RESULT" || true
}

cleanup() {
  local rc=$?
  trap - EXIT
  if [[ -n $CONTAINER ]]; then
    "$ENGINE" rm --force --volumes "$CONTAINER" > /dev/null 2>&1 || true
  fi
  if [[ -n $SCRATCH ]]; then
    rm -rf "$SCRATCH"
  fi
  write_result
  exit "$rc"
}
trap cleanup EXIT
trap 'OUTCOME=infra; STEP=; exit 3' INT TERM HUP

infra() {
  STEP=$1
  OUTCOME=infra
  echo "live-contract: infrastructure failure at $1: $2" >&2
  exit 3
}

contract_failure() {
  STEP=$1
  OUTCOME=fail
  echo "live-contract: contract failure at $1" >&2
  exit 1
}

[[ -n $IMAGE && $# -eq 1 ]] || {
  echo "usage: tests/live/run.sh <image>" >&2
  exit 2
}

command -v "$ENGINE" > /dev/null 2>&1 \
  || infra engine "$ENGINE is not on PATH (set CONTAINER_ENGINE to docker or podman)"
# The agent starts the worker beside it and no other.
for binary in "$TYR" "$TYR_AGENT" "$(dirname -- "$TYR_AGENT")/tyr-agent-worker"; do
  [[ -x $binary ]] || infra binaries "$binary is missing: run cargo build first"
done
[[ -r ${TYR_ACC_FAKETIME_LIB:-} ]] \
  || infra binaries "TYR_ACC_FAKETIME_LIB does not name libfaketime: run inside the dev shell"
for tool in python3 jq check-jsonschema oathtool; do
  command -v "$tool" > /dev/null 2>&1 || infra binaries "$tool is not on PATH: run inside the dev shell"
done

SCRATCH=$(mktemp -d)
chmod 700 "$SCRATCH"

echo "live-contract: pull $IMAGE"
"$ENGINE" pull --quiet "$IMAGE" > /dev/null 2> "$SCRATCH/pull.err" \
  || infra pull "could not pull the image"

# No volume: /data is a tmpfs, so the fixture vanishes with the container. The sign-in and
# unauthenticated (prelogin) rate limits are raised because the test signs in many times from one
# address (bitwarden-contracts.md 17.7).
echo "live-contract: start the container"
CONTAINER=$("$ENGINE" run --detach --tmpfs /data --publish 127.0.0.1::80 \
  --env SIGNUPS_ALLOWED=true --env LOGIN_RATELIMIT_SECONDS=1 --env LOGIN_RATELIMIT_MAX_BURST=1000 \
  --env UNAUTHENTICATED_RATELIMIT_SECONDS=1 --env UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000 \
  "$IMAGE" 2> "$SCRATCH/run.err") || infra start "the container did not start"

port_line=$("$ENGINE" port "$CONTAINER" 80/tcp 2> /dev/null | head -n 1) || true
PORT=${port_line##*:}
[[ $PORT =~ ^[0-9]+$ ]] || infra start "no published port"
SERVER=http://127.0.0.1:$PORT

# Wait for the server, bounded (60 s), with no fixed sleep: a short poll of /alive.
echo "live-contract: wait for the server"
ready=0
for _ in $(seq 1 120); do
  if python3 -c 'import sys, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=2)' \
    "$SERVER/alive" > /dev/null 2>&1; then
    ready=1
    break
  fi
  [[ $("$ENGINE" inspect --format '{{.State.Running}}' "$CONTAINER" 2> /dev/null) == true ]] \
    || infra start "the container stopped"
  sleep 0.5
done
((ready)) || infra ready "the server did not answer within 60 seconds"

version_line=$("$ENGINE" exec "$CONTAINER" /vaultwarden --version 2> /dev/null | head -n 1) || true
if [[ $version_line =~ ^Vaultwarden[[:space:]]+([0-9][0-9A-Za-z._+-]*)$ ]]; then
  SERVER_VERSION=${BASH_REMATCH[1]}
fi

echo "live-contract: seed"
export PYTHONDONTWRITEBYTECODE=1
OUTCOME=fail
STEP=seed
python3 -B "$HERE/seed.py" "$SERVER" "$SCRATCH/fixture.json" || contract_failure seed

echo "live-contract: drive"
step_file=$SCRATCH/step
rc=0
LIVE_STEP_FILE=$step_file TYR_BIN=$TYR TYR_AGENT_BIN=$TYR_AGENT \
  python3 -B "$HERE/contract.py" "$SCRATCH/fixture.json" || rc=$?
if ((rc != 0)); then
  failed=driver
  if [[ -s $step_file ]]; then
    candidate=$(cat "$step_file")
    for known in "${STEPS[@]}"; do
      [[ $candidate == "$known" ]] && failed=$known
    done
  fi
  contract_failure "$failed"
fi

# The acceptance scenario, once per account. Its output is step names and failures with no secret.
# TYR_ACC_* are exported inside a subshell only, never by this shell.
echo "live-contract: acceptance"
OUTCOME=fail
STEP=acceptance
for label in $(jq -r '.accounts | keys[]' "$SCRATCH/fixture.json"); do
  echo "live-contract: acceptance: $label"
  acc=".accounts[\"$label\"]"
  fx() { jq -r "$acc$1" "$SCRATCH/fixture.json"; }
  # The other account is the profile `work` of the two-profile steps.
  second=$(jq -r --arg l "$label" 'first(.accounts | keys[] | select(. != $l))' \
    "$SCRATCH/fixture.json")
  fx2() { jq -r ".accounts[\"$second\"]$1" "$SCRATCH/fixture.json"; }
  rc=0
  # A subshell exports the values for the script alone and keeps them off every command line.
  (
    export TYR_ACC_SERVER="$SERVER"
    TYR_ACC_EMAIL=$(fx .email)
    TYR_ACC_PASSWORD=$(fx .password)
    TYR_ACC_ACCOUNT_TOTP_SEED=$(fx .totp_seed)
    TYR_ACC_TOTP_LAST_STEP=$(fx .totp_last_step)
    TYR_ACC_FOLDER=$(fx .folder)
    TYR_ACC_UNIQUE_NAME=$(fx .items.unique.name)
    TYR_ACC_UNIQUE_PASSWORD=$(fx .items.unique.password)
    TYR_ACC_UNIQUE_TOTP_SEED=$(fx .items.unique.totp)
    TYR_ACC_UNIQUE_URI=$(fx .items.unique.uri)
    TYR_ACC_DUP_NAME=$(fx '.items["dup-a"].name')
    TYR_ACC_DUP_USER_A=$(fx '.items["dup-a"].username')
    TYR_ACC_DUP_USER_B=$(fx '.items["dup-b"].username')
    TYR_ACC_RICH_NAME=$(fx .items.rich.name)
    TYR_ACC_RICH_PASSWORD=$(fx .items.rich.password)
    TYR_ACC_RICH_HISTORY_PASSWORD=$(fx .items.rich.history_password)
    TYR_ACC_RICH_FIELDS=$(fx '.items.rich.fields | tojson')
    TYR_ACC_BLOB_NAME=$(fx .items.blob.name)
    TYR_ACC_BLOB_USER=$(fx .items.blob.username)
    TYR_ACC_BLOB_PASSWORD=$(fx .items.blob.password)
    TYR_ACC_BLOB_TOTP_SEED=$(fx .items.blob.totp)
    TYR_ACC_BLOB_NOTES=$(fx .items.blob.notes)
    TYR_ACC_BLOB_URI=$(fx .items.blob.uri)
    TYR_ACC_BLOB_OTHER_URI=$(fx .items.blob.uri_other)
    export TYR_ACC_EMAIL TYR_ACC_PASSWORD TYR_ACC_ACCOUNT_TOTP_SEED TYR_ACC_TOTP_LAST_STEP \
      TYR_ACC_FOLDER TYR_ACC_UNIQUE_NAME TYR_ACC_UNIQUE_PASSWORD TYR_ACC_UNIQUE_TOTP_SEED \
      TYR_ACC_UNIQUE_URI \
      TYR_ACC_DUP_NAME TYR_ACC_DUP_USER_A TYR_ACC_DUP_USER_B \
      TYR_ACC_RICH_NAME TYR_ACC_RICH_PASSWORD TYR_ACC_RICH_HISTORY_PASSWORD TYR_ACC_RICH_FIELDS
    export TYR_ACC_BLOB_NAME TYR_ACC_BLOB_USER TYR_ACC_BLOB_PASSWORD TYR_ACC_BLOB_TOTP_SEED \
      TYR_ACC_BLOB_NOTES TYR_ACC_BLOB_URI TYR_ACC_BLOB_OTHER_URI
    TYR_ACC_SECOND_EMAIL=$(fx2 .email)
    TYR_ACC_SECOND_PASSWORD=$(fx2 .password)
    TYR_ACC_SECOND_TOTP_SEED=$(fx2 .totp_seed)
    TYR_ACC_SECOND_TOTP_LAST_STEP=$(fx2 .totp_last_step)
    export TYR_ACC_SECOND_EMAIL TYR_ACC_SECOND_PASSWORD TYR_ACC_SECOND_TOTP_SEED \
      TYR_ACC_SECOND_TOTP_LAST_STEP
    export TYR_ACC_OTHER_CLIENT="$HERE/other_client.py"
    export TYR_ACC_OLD_AGENT="$HERE/old_agent.py"
    export TYR_BIN="$TYR" TYR_AGENT_BIN="$TYR_AGENT"
    exec sh "$ROOT/docs/architecture/cli-acceptance.sh"
  ) || rc=$?
  ((rc == 0)) || contract_failure acceptance
done

OUTCOME=pass
STEP=
echo "live-contract: pass ($IMAGE${SERVER_VERSION:+, $SERVER_VERSION})"
