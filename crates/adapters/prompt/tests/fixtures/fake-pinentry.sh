#!/bin/sh
# A test double of a pinentry (`pinentry-protocol.md`): synthetic values only.
# Usage: fake-pinentry.sh <records-dir> <scenario> [more arguments]
# It records, per run n: argv.n, env.n, pid.n and in.n (every line it received).
dir=$1
scenario=$2
n=1
while [ -e "$dir/pid.$n" ]; do n=$((n + 1)); done
echo $$ > "$dir/pid.$n"
printf '%s\n' "$@" > "$dir/argv.$n"
env > "$dir/env.$n"
: > "$dir/in.$n"
[ "$scenario" = "exit-early" ] && exit 1
echo "OK Pleased to meet you"
while IFS= read -r line; do
    printf '%s\n' "$line" >> "$dir/in.$n"
    case "$line" in
    GETPIN*)
        case "$scenario" in
        value) echo "D example-secret"; echo "OK" ;;
        value-second) echo "D second-example"; echo "OK" ;;
        code) echo "D 123456"; echo "OK" ;;
        answers)
            # What the test left in answer.<n> (else answer): the first line, or CANCEL.
            f="$dir/answer.$n"
            [ -f "$f" ] || f="$dir/answer"
            IFS= read -r answer < "$f"
            if [ "$answer" = "CANCEL" ]; then
                echo "ERR 83886179 Operation cancelled <Pinentry>"
            else
                echo "D $answer"; echo "OK"
            fi
            ;;
        escapes) echo "D a%25b"; echo "D %0D%0Ac"; echo "OK" ;;
        split) echo "S PROGRESS x"; echo "# a comment"; echo "D part-one-"; echo "D part-two"; echo "OK" ;;
        empty) echo "OK" ;;
        cancel) echo "ERR 83886179 Operation cancelled <Pinentry>" ;;
        timeout) echo "ERR 83886142 Timeout <Pinentry>" ;;
        garbage) echo "nonsense" ;;
        oversize) printf 'D %0600d\n' 0; printf 'D %0600d\n' 0; echo "OK" ;;
        exit-after-getpin) exit 3 ;;
        esac
        ;;
    BYE*) echo "OK closing connection"; exit 0 ;;
    *) echo "OK" ;;
    esac
done
