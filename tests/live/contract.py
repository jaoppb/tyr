#!/usr/bin/env python3
"""Drive the real `tyr` and `tyr-agent` binaries against the seeded Vaultwarden (#87).

Usage: contract.py <seed-output-json>

Environment:
  TYR_BIN, TYR_AGENT_BIN  the binaries (default: target/debug/tyr and target/debug/tyr-agent)
  LIVE_STEP_FILE          when set, the name of the failed step is written there

Per account, with a scratch state directory and a scratch agent socket, in order:

  login-wrong-password  `auth login` with a wrong password: exit 5
  login                 `auth login` with the right password and a fresh TOTP code: exit 0
                        (prelogin, the password grant, the second factor, the key unwrap)
  status                `auth status --json` and `vault status --json` against the schema
  sync                  `vault sync --json`: refresh and /sync (the counts of the fixture)
  items                 `item list`, `item get` and `item totp` equal the seeded values
  logout                `auth logout`: exit 0 and the cache is gone
  leak-check            no seeded secret in anything the binaries wrote to stdout or stderr

Exit 0 when every step held for both accounts, 1 on the first failure. A failure prints the step
name, the exit code and tyr's stderr (free of secrets by TM-LEAK-1) and nothing it decrypted.
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCHEMA = os.path.join(ROOT, "docs", "architecture", "cli-output.schema.json")
TYR = os.environ.get("TYR_BIN") or os.path.join(ROOT, "target", "debug", "tyr")
AGENT = os.environ.get("TYR_AGENT_BIN") or os.path.join(ROOT, "target", "debug", "tyr-agent")
TIMEOUT = 120

# The TOTP helpers of the seeder: one implementation of RFC 6238 for both scripts.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import seed  # noqa: E402


class StepFailed(Exception):
    def __init__(self, step, message, stderr=""):
        super().__init__(message)
        self.step = step
        self.message = message
        self.stderr = stderr


# --- Running the binaries -----------------------------------------------------------------------


class Run:
    """The result of one tyr call."""

    def __init__(self, code, out, err):
        self.code, self.out, self.err = code, out, err


class Session:
    """One account's scratch environment: state directory, agent socket and a running agent."""

    def __init__(self, account_label):
        self.label = account_label
        self.dir = tempfile.mkdtemp(prefix="tyr-live-")
        os.chmod(self.dir, 0o700)
        self.state_home = os.path.join(self.dir, "state")
        os.mkdir(self.state_home, 0o700)
        self.runtime = os.path.join(self.dir, "run")
        os.mkdir(self.runtime, 0o700)
        self.sock = os.path.join(self.dir, "agent.sock")
        self.agent = None
        self.agent_log = os.path.join(self.dir, "agent.log")
        self.captured = []  # stdout and stderr of every tyr call, for the leak check

    def env(self):
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": self.dir,
            "XDG_STATE_HOME": self.state_home,
            "XDG_RUNTIME_DIR": self.runtime,
            "TYR_AGENT_SOCK": self.sock,
        }
        return env  # no TYR_LOG: the default level of both binaries

    def start_agent(self, step):
        log = open(self.agent_log, "wb")
        self.agent = subprocess.Popen(
            [AGENT], env=self.env(), stdin=subprocess.DEVNULL, stdout=log, stderr=log
        )
        log.close()
        deadline = time.monotonic() + 10
        while not os.path.exists(self.sock):
            if self.agent.poll() is not None or time.monotonic() > deadline:
                raise StepFailed(step, "tyr-agent did not create its socket")
            time.sleep(0.05)

    def stop_agent(self):
        if self.agent is None:
            return
        if self.agent.poll() is None:
            self.agent.send_signal(signal.SIGTERM)
            try:
                self.agent.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.agent.kill()
                self.agent.wait()
        self.agent = None

    def tyr(self, args, stdin="", plaintext=False):
        # `plaintext` marks a call whose stdout legitimately shows decrypted values (item get/totp):
        # it stays out of the leak check, which covers everything else.
        proc = subprocess.run(
            [TYR, *args],
            env=self.env(),
            input=stdin,
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )
        self.captured.extend([proc.stderr] if plaintext else [proc.stdout, proc.stderr])
        return Run(proc.returncode, proc.stdout, proc.stderr)

    def agent_output(self):
        try:
            with open(self.agent_log, errors="replace") as handle:
                return handle.read()
        except OSError:
            return ""

    def cleanup(self):
        self.stop_agent()
        shutil.rmtree(self.dir, ignore_errors=True)


def expect(step, run, code):
    if run.code != code:
        raise StepFailed(step, f"exit {run.code}, wanted {code}", run.err)


def valid(session, step, definition, document):
    """Validate a JSON text against $defs/<definition> of the CLI schema."""
    wrapper = os.path.join(session.dir, "schema.json")
    target = os.path.join(session.dir, "document.json")
    with open(wrapper, "w") as handle:
        json.dump(
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$ref": f"file://{SCHEMA}#/$defs/{definition}",
            },
            handle,
        )
    with open(target, "w") as handle:
        handle.write(document)
    proc = subprocess.run(
        ["check-jsonschema", "--schemafile", wrapper, target], capture_output=True, text=True
    )
    if proc.returncode != 0:
        raise StepFailed(step, f"the output does not validate against $defs/{definition}")


# --- Steps ----------------------------------------------------------------------------------------


def step_login_wrong_password(session, account, server):
    run = session.tyr(
        ["auth", "login", "--server", server, "--email", account["email"], "--password-stdin"],
        stdin="not-the-password\n",
    )
    expect("login-wrong-password", run, 5)


def step_login(session, account, server):
    code_step = seed.wait_for_step_after(account["totp_last_step"])
    account["totp_last_step"] = code_step
    code = seed.totp_code(account["totp_seed"], code_step)
    run = session.tyr(
        [
            "auth", "login", "--server", server, "--email", account["email"], "--password-stdin",
        ],
        stdin=f"{account['password']}\n{code}\n",
    )
    expect("login", run, 0)
    if "left out" in run.err:
        raise StepFailed("login", "the sign-in sync dropped entries", run.err)


def step_status(session, account):
    run = session.tyr(["auth", "status", "--json"])
    expect("status", run, 0)
    valid(session, "status", "auth_status", run.out)
    status = json.loads(run.out)
    if status["logged_in"] is not True or status["email"] != account["email"]:
        raise StepFailed("status", "auth status does not show the account as logged in")
    run = session.tyr(["vault", "status", "--json"])
    expect("status", run, 0)
    valid(session, "status", "vault_status", run.out)
    status = json.loads(run.out)
    if status["agent"] != "reachable" or status["state"] != "unlocked":
        raise StepFailed("status", "vault status does not show an unlocked vault")


def step_sync(session, account):
    run = session.tyr(["vault", "sync", "--json"])
    expect("sync", run, 0)
    valid(session, "sync", "vault_sync", run.out)
    counts = json.loads(run.out)
    wanted_items = len(account["items"])
    if counts["items"] != wanted_items or counts["folders"] != 1:
        raise StepFailed("sync", "the sync counts differ from the fixture", run.err)
    if "left out" in run.err:
        raise StepFailed("sync", "the sync left entries out", run.err)


def step_items(session, account):
    """`tyr item list`, `item get` and `item totp` against the seeded values."""
    run = session.tyr(["item", "list", "--json"])
    expect("items", run, 0)
    valid(session, "items", "item_list", run.out)
    listed = json.loads(run.out)
    if sorted(entry["name"] for entry in listed) != sorted(
        item["name"] for item in account["items"].values()
    ):
        raise StepFailed("items", "item list does not hold the seeded names")
    run = session.tyr(["folder", "list", "--json"])
    expect("items", run, 0)
    valid(session, "items", "folder_list", run.out)
    if [entry["name"] for entry in json.loads(run.out)] != [account["folder"]]:
        raise StepFailed("items", "folder list differs from the seeded folder")

    for ref, want in account["items"].items():
        # The duplicates share a name: the username picks the item.
        select = [want["name"], "--username", want["username"]]
        run = session.tyr(["item", "get", *select, "--json"], plaintext=True)
        expect("items", run, 0)
        valid(session, "items", "item_get", run.out)
        got = json.loads(run.out)
        for kind in ("name", "username", "password"):
            if got.get(kind) != want[kind]:
                raise StepFailed("items", f"the {kind} of {ref} differs from the seeded value")
        if got.get("has_totp") is not (want["totp"] is not None):
            raise StepFailed("items", f"has_totp of {ref} differs from the seeded value")

    unique = account["items"]["unique"]
    run = session.tyr(["item", "totp", unique["name"], "--json"], plaintext=True)
    expect("items", run, 0)
    valid(session, "items", "item_totp", run.out)
    code = json.loads(run.out)["code"]
    now = int(time.time()) // 30
    if code not in {seed.totp_code(unique["totp"], step) for step in (now - 1, now, now + 1)}:
        raise StepFailed("items", "item totp differs from the code of the seeded secret")


def step_logout(session, account):
    run = session.tyr(["auth", "logout"])
    expect("logout", run, 0)
    if os.path.exists(os.path.join(session.state_home, "tyr", "vault.json")):
        raise StepFailed("logout", "vault.json is still there after logout")


def step_leak_check(session, account):
    needles = [account["password"], account["totp_seed"]]
    for item in account["items"].values():
        needles.append(item["password"])
        if item["totp"]:
            needles.append(item["totp"])
    haystack = "\n".join(session.captured + [session.agent_output()])
    if any(needle in haystack for needle in needles):
        raise StepFailed("leak-check", "a seeded secret appears in the output of tyr or tyr-agent")


# --- Main -------------------------------------------------------------------------------------------


def run_account(label, account, server):
    print(f"contract: {label}", flush=True)
    session = Session(label)
    try:
        session.start_agent("login")
        for name, call in [
            ("login-wrong-password", lambda: step_login_wrong_password(session, account, server)),
            ("login", lambda: step_login(session, account, server)),
            ("status", lambda: step_status(session, account)),
            ("sync", lambda: step_sync(session, account)),
            ("items", lambda: step_items(session, account)),
            ("logout", lambda: step_logout(session, account)),
        ]:
            print(f"contract: {label}: {name}", flush=True)
            call()
        session.stop_agent()
        print(f"contract: {label}: leak-check", flush=True)
        step_leak_check(session, account)
    finally:
        session.cleanup()


def main(argv):
    if len(argv) != 2:
        print("usage: contract.py <seed-output-json>", file=sys.stderr)
        return 2
    with open(argv[1]) as handle:
        fixture = json.load(handle)
    server = fixture["server"]
    for label, account in fixture["accounts"].items():
        try:
            run_account(label, account, server)
            # The acceptance scenario signs in again: tell it which second-factor codes are used.
            with open(argv[1], "w") as handle:
                json.dump(fixture, handle)
        except StepFailed as err:
            print(f"contract: FAILED step {err.step}: {err.message}", file=sys.stderr)
            if err.stderr:
                print(err.stderr.rstrip(), file=sys.stderr)
            step_file = os.environ.get("LIVE_STEP_FILE")
            if step_file:
                with open(step_file, "w") as handle:
                    handle.write(err.step)
            return 1
        except (subprocess.TimeoutExpired, OSError, ValueError, KeyError) as err:
            # Never print the message: it could carry a path or a value from the fixture.
            print(f"contract: FAILED: unexpected {type(err).__name__}", file=sys.stderr)
            return 1
    print("contract: done", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
