#!/usr/bin/env bash
# Offline test of the loader path that `just gui` and `just gallery` give the window (`_gui-run`):
# which entries of TYR_GUI_LIBRARY_PATH and TYR_GUI_HOST_LIBRARY_PATH reach it, and which are
# refused before it starts. The loader reads an empty entry, and one that is not absolute, from the
# working directory, where anybody may have put a library.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
failed=0

window() { # <TYR_GUI_LIBRARY_PATH> <TYR_GUI_HOST_LIBRARY_PATH>: the loader path the window sees
    # shellcheck disable=SC2016 # the program that is started expands it, not this script
    TYR_GUI_LIBRARY_PATH="$1" TYR_GUI_HOST_LIBRARY_PATH="$2" LD_LIBRARY_PATH="" \
        just --justfile "$root/justfile" _gui-run \
        "$BASH" -c 'echo "started with ${LD_LIBRARY_PATH-none}"' 2>/dev/null
}

expect() { # <exit status> <output> <description> <the two lists>
    local status=0 output
    output="$(window "$4" "$5")" || status=$?
    if [ "$status" -ne "$1" ] || [ "$output" != "$2" ]; then
        echo "FAIL: $3: exit $status with '$output', want $1 with '$2'" >&2
        failed=1
    else
        echo "ok: $3"
    fi
}

expect 0 "started with /a:/b" "the two lists are joined" /a /b
expect 0 "started with /a:/b:/c" "a list is split at a semicolon as at a colon" "/a;/b" /c
expect 0 "started with /a:/b" "an empty entry is left out" ":/a:;" ":/b:"
expect 0 "started with none" "no entry leaves no loader path" "" ""
expect 1 "" "a relative directory is refused" lib /b
expect 1 "" "a relative directory of the host is refused" /a lib
expect 1 "" "a relative directory after a semicolon is refused" "/a;lib" ""
expect 1 "" "a relative directory of the host after a semicolon is refused" "" "/b;lib"
expect 1 "" "the working directory is refused" "/a:." ""

exit "$failed"
