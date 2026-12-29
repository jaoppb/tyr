#!/bin/sh
# Lint the shipped units with their placeholders filled: systemd-analyze on Linux, plutil on macOS
# (#59). `$1` is a scratch directory for the filled files.
set -eu
out=$1
rm -rf "$out"
mkdir -p "$out/runtime"
chmod 0700 "$out/runtime"
program=$(command -v true)
for unit in units/systemd/* units/launchd/*; do
    sed "s|@TYR_AGENT@|$program|g; s|@SOCKET@|/tmp/tyr-units-lint/agent.sock|g" "$unit" \
        >"$out/$(basename "$unit")"
done
if [ "$(uname)" = Darwin ]; then
    plutil -lint "$out"/*.plist
else
    # `verify` exits 0 on a warning: any output is a failure.
    report=$(XDG_RUNTIME_DIR="$PWD/$out/runtime" systemd-analyze --user verify --man=no \
        "$out/tyr-agent.service" "$out/tyr-agent.socket" 2>&1) || { echo "$report"; exit 1; }
    if printf '%s\n' "$report" | grep -E 'tyr-agent\.(service|socket)'; then
        exit 1
    fi
fi
