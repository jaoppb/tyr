#!/usr/bin/env python3
"""A stand-in for an agent of protocol 1, left running across an upgrade (#199).

Usage: old_agent.py <socket-path> <log-path>

It answers the first line of each connection, the CLI's `hello`, with protocol 1, and appends one
JSON line per connection to <log-path>: {"received": "<every byte the connection sent>"}.
`docs/architecture/cli-acceptance.sh` starts it through TYR_ACC_OLD_AGENT and kills it; it ends on
its own after two minutes.
"""

import json
import os
import signal
import socket
import sys

LIFETIME_SECONDS = 120
READ_SECONDS = 10


def serve(connection, log):
    connection.settimeout(READ_SECONDS)
    received = b""
    answered = False
    try:
        while chunk := connection.recv(4096):
            received += chunk
            if not answered and b"\n" in received:
                hello = json.loads(received.split(b"\n", 1)[0])
                answer = {"protocol": 1, "build": "0.3.1", "capabilities": []}
                line = json.dumps({"id": hello.get("id"), "ok": answer})
                connection.sendall(line.encode() + b"\n")
                answered = True
    finally:
        with open(log, "a") as handle:
            handle.write(json.dumps({"received": received.decode(errors="replace")}) + "\n")


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    path, log = argv[1], argv[2]
    signal.alarm(LIFETIME_SECONDS)
    os.umask(0o177)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        # The path appears only once the socket listens.
        server.bind(path + ".new")
        server.listen()
        os.rename(path + ".new", path)
        while True:
            connection, _ = server.accept()
            with connection:
                try:
                    serve(connection, log)
                except (OSError, ValueError) as err:
                    print(f"old-agent: {type(err).__name__}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
