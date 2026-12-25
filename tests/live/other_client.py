#!/usr/bin/env python3
"""The other client of the acceptance write pass (#140).

Usage: other_client.py verify <expected-json>
       other_client.py snapshot <cipher-id> <output-json>
       other_client.py same <cipher-id> <snapshot-json>
       other_client.py kept <cipher-id> <snapshot-json> live|trashed
       other_client.py roundtrip <cipher-id> <snapshot-json>
       other_client.py change <cipher-id> <new-name>
       other_client.py create <name>
       other_client.py remove <cipher-id>

It signs in to the server on its own, syncs and decrypts with the code of seed.py, which is written
without `tyr-crypto`. `docs/architecture/cli-acceptance.sh` calls it through TYR_ACC_OTHER_CLIENT.

  verify     every folder and item of <expected-json> decrypts to the given values, and no id of
             its `absent` list is on the server
  snapshot   keep one cipher object as /sync returns it
  same       the cipher object is still the one of the snapshot
  kept       a blob cipher still has the snapshot's `data` and `key`, byte for byte, and is in the
             trash or out of it as named
  roundtrip  after a password edit of the rich item, nothing but the password, its history and the
             revision dates changed, and they changed as bitwarden-contracts.md section 21.11 says
  change     rename the item behind tyr's cache, late enough for tyr's next edit to be refused
  create     create a login item with the password TYR_ACC_NEW_PASSWORD and print its id
  remove     delete the item for good

Environment:
  TYR_ACC_SERVER, TYR_ACC_EMAIL, TYR_ACC_PASSWORD, TYR_ACC_ACCOUNT_TOTP_SEED  the account
  TYR_ACC_WORK   the script's 0700 scratch directory: the access token is kept there (0600), and
                 `last_step` holds the last second-factor step used by tyr or by this client
  roundtrip only: TYR_ACC_RICH_PASSWORD, TYR_ACC_RICH_NEW_PASSWORD,
                 TYR_ACC_RICH_HISTORY_PASSWORD, TYR_ACC_RICH_FIELDS (the seeder's JSON)

A failure prints what differs, never a value, a key or a token.
"""

import base64
import datetime
import hashlib
import json
import os
import secrets
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import seed  # noqa: E402

# The keys of a /sync cipher object that an update sends back (bitwarden-contracts.md 21.4).
UPDATE_KEYS = (
    "archivedDate",
    "favorite",
    "fields",
    "folderId",
    "key",
    "login",
    "name",
    "notes",
    "organizationId",
    "passwordHistory",
    "reprompt",
    "type",
)


def check(condition, message):
    if not condition:
        raise seed.StepFailed(message)


class Client:
    """One signed-in session, kept in the scratch directory between calls."""

    def __init__(self):
        self.server = os.environ["TYR_ACC_SERVER"].rstrip("/")
        self.work = os.environ["TYR_ACC_WORK"]
        email = os.environ["TYR_ACC_EMAIL"]
        prelogin = seed.request(
            self.server, "POST", "/identity/accounts/prelogin", json_body={"email": email}
        )
        kdf = {"kind": "pbkdf2", "iterations": prelogin["kdfIterations"]}
        if prelogin["kdf"] == 1:
            kdf.update(
                kind="argon2id",
                memory_mib=prelogin["kdfMemory"],
                parallelism=prelogin["kdfParallelism"],
            )
        self.account = {
            "email": email,
            "password": os.environ["TYR_ACC_PASSWORD"],
            "totp_seed": os.environ["TYR_ACC_ACCOUNT_TOTP_SEED"],
            "kdf": kdf,
            "_device": "00000000-0000-4000-8000-" + secrets.token_hex(6),
        }
        self.account["_master_key"] = seed.master_key(self.account["password"], email, kdf)
        self.token = self._token()

    def _token(self):
        cache = os.path.join(self.work, "other-client-token")
        if os.path.exists(cache):
            with open(cache) as handle:
                return handle.read()
        step_file = os.path.join(self.work, "last_step")
        with open(step_file) as handle:
            last = int(handle.read())
        step = seed.wait_for_step_after(last)
        with open(step_file, "w") as handle:
            handle.write(f"{step}\n")
        token = seed.sign_in(self.server, self.account, step)["access_token"]
        fd = os.open(cache, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(token)
        return token

    def sync(self):
        answer = seed.request(
            self.server, "GET", "/api/sync?excludeDomains=true", token=self.token
        )
        self.user_id = answer["profile"]["id"]
        self.user_key = seed.dec_bytes(
            answer["profile"]["key"], seed.stretch(self.account["_master_key"])
        )
        self.folders = {f["id"]: f["name"] for f in answer["folders"]}
        self.ciphers = {c["id"]: c for c in answer["ciphers"]}
        return self

    def cipher(self, cipher_id):
        check(cipher_id in self.ciphers, "the item is not on the server")
        return self.ciphers[cipher_id]

    def key_of(self, cipher):
        if cipher["key"] is None:
            return self.user_key
        return seed.dec_bytes(cipher["key"], self.user_key)


def opened(cipherstring, key):
    return None if cipherstring is None else seed.dec_string(cipherstring, key)


def plain_item(client, cipher):
    """The values of one login item, in the shape of the script's expectations."""
    key = client.key_of(cipher)
    login = cipher["login"]
    return {
        "name": opened(cipher["name"], key),
        "username": opened(login.get("username"), key),
        "password": opened(login.get("password"), key),
        "totp": opened(login.get("totp"), key),
        "notes": opened(cipher.get("notes"), key),
        "uris": [[opened(u["uri"], key), u.get("match")] for u in login.get("uris") or []],
        "folder": cipher.get("folderId"),
        "trashed": cipher.get("deletedDate") is not None,
    }


def verify(client, path):
    with open(path) as handle:
        expected = json.load(handle)
    client.sync()
    for folder_id, name in expected["folders"].items():
        check(folder_id in client.folders, "a folder tyr wrote is not on the server")
        check(opened(client.folders[folder_id], client.user_key) == name, "a folder name differs")
    for cipher_id, want in expected["items"].items():
        got = plain_item(client, client.cipher(cipher_id))
        differs = sorted(field for field in got if got[field] != want.get(field))
        check(not differs, f"item `{want['name']}` differs in: {', '.join(differs)}")
    for gone in expected["absent"]:
        check(
            gone not in client.ciphers and gone not in client.folders,
            "a deleted object is still on the server",
        )


def load(path):
    with open(path) as handle:
        return json.load(handle)


def roundtrip(client, cipher_id, snapshot):
    before = load(snapshot)
    after = client.sync().cipher(cipher_id)
    for field in ("key", "name", "notes", "fields", "favorite", "reprompt", "folderId"):
        check(after.get(field) == before.get(field), f"the edit changed `{field}`")
    for field in ("username", "totp"):
        check(
            after["login"].get(field) == before["login"].get(field),
            f"the edit changed `login.{field}`",
        )
    key = client.key_of(after)
    stored, kept = before["login"]["uris"], after["login"]["uris"]
    check(len(kept) == len(stored), "the edit changed the number of URIs")
    for old, new in zip(stored, kept):
        # The seeded entries have no checksum: the edit adds it and touches nothing else (21.18).
        check(
            (new["uri"], new.get("match")) == (old["uri"], old.get("match")),
            "the edit changed a stored URI",
        )
        digest = hashlib.sha256(opened(new["uri"], key).encode()).digest()
        check(
            opened(new["uriChecksum"], key) == base64.b64encode(digest).decode(),
            "a stored URI has no correct checksum after the edit",
        )
    check(after["favorite"] is True and after["reprompt"] == 1, "favorite or reprompt was lost")

    history = after["passwordHistory"]
    check(history[1:] == before["passwordHistory"], "the earlier history entries changed")
    check(
        len(history) == len(before["passwordHistory"]) + 1
        and history[0]["password"] == before["login"]["password"],
        "the old password did not move unchanged into the history",
    )
    check(
        after["login"]["passwordRevisionDate"] != before["login"]["passwordRevisionDate"],
        "the password revision date did not move",
    )

    check(
        opened(after["login"]["password"], key) == os.environ["TYR_ACC_RICH_NEW_PASSWORD"],
        "the new password differs",
    )
    check(
        [opened(entry["password"], key) for entry in history]
        == [os.environ["TYR_ACC_RICH_PASSWORD"], os.environ["TYR_ACC_RICH_HISTORY_PASSWORD"]],
        "the history does not decrypt to the two earlier passwords",
    )
    fields = [
        {
            "type": field["type"],
            "name": opened(field["name"], key),
            "value": opened(field["value"], key),
            "linkedId": field["linkedId"],
        }
        for field in after["fields"]
    ]
    check(fields == json.loads(os.environ["TYR_ACC_RICH_FIELDS"]), "the custom fields differ")


def kept(client, cipher_id, snapshot, state):
    before = load(snapshot)
    after = client.sync().cipher(cipher_id)
    check(isinstance(before.get("data"), str), "the snapshot holds no blob")
    for field in ("data", "key"):
        check(after.get(field) == before.get(field), f"the blob's `{field}` changed")
    check(after["name"] is None and after["login"] is None, "the blob became a legacy cipher")
    check((after["deletedDate"] is not None) == (state == "trashed"), f"the item is not {state}")


def change(client, cipher_id, name):
    cipher = client.sync().cipher(cipher_id)
    # The server accepts a stale date for just under 2 s (21.6): write later than that, so that
    # the date tyr holds is refused.
    revised = datetime.datetime.fromisoformat(cipher["revisionDate"]).timestamp()
    time.sleep(max(0.0, revised + 3 - time.time()))
    body = {field: cipher[field] for field in UPDATE_KEYS if field in cipher}
    body["login"] = {k: v for k, v in cipher["login"].items() if k != "uri"}
    body["name"] = seed.enc_string(name, client.key_of(cipher))
    body["encryptedFor"] = client.user_id
    body["lastKnownRevisionDate"] = cipher["revisionDate"]
    seed.request(
        client.server, "PUT", f"/api/ciphers/{cipher_id}", json_body=body, token=client.token
    )


def create(client, name):
    client.sync()

    def seal(value):
        return seed.enc_string(value, client.user_key)

    body = {
        "type": 1,
        "name": seal(name),
        "folderId": None,
        "key": None,
        "login": {"password": seal(os.environ["TYR_ACC_NEW_PASSWORD"]), "uris": []},
        "encryptedFor": client.user_id,
    }
    answer = seed.request(
        client.server, "POST", "/api/ciphers", json_body=body, token=client.token
    )
    print(answer["id"])


def remove(client, cipher_id):
    seed.request(client.server, "DELETE", f"/api/ciphers/{cipher_id}", token=client.token)


def run(command, args):
    client = Client()
    if command == "verify":
        verify(client, *args)
    elif command == "snapshot":
        cipher_id, output = args
        with open(output, "w") as handle:
            json.dump(client.sync().cipher(cipher_id), handle)
    elif command == "same":
        cipher_id, snapshot = args
        check(client.sync().cipher(cipher_id) == load(snapshot), "the server's item changed")
    elif command == "kept":
        kept(client, *args)
    elif command == "roundtrip":
        roundtrip(client, *args)
    elif command == "change":
        change(client, *args)
    elif command == "create":
        create(client, *args)
    elif command == "remove":
        remove(client, *args)


def main(argv):
    arity = {"verify": 1, "snapshot": 2, "same": 2, "kept": 3, "roundtrip": 2, "change": 2, "create": 1, "remove": 1}
    if len(argv) < 2 or arity.get(argv[1]) != len(argv) - 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        run(argv[1], argv[2:])
    except seed.StepFailed as err:
        print(f"other-client: FAILED: {err}", file=sys.stderr)
        return 1
    except Exception as err:  # the type only: a message could echo a value
        print(f"other-client: FAILED: unexpected {type(err).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
