#!/usr/bin/env python3
"""Seed a throwaway Vaultwarden with the two-account fixture (#87).

Usage: seed.py <server-url> <output-json>

Registers two accounts (PBKDF2 and Argon2id), turns on TOTP for both, creates a folder and five
login items per account (one with custom fields, a password history, `favorite` and `reprompt`;
one stored as a blob), signs in again and checks that /sync returns what was created. The
output file (mode 0600) holds everything the driver needs, secrets included, so it lives only in
the scratch directory of run.sh.

Written against docs/architecture/bitwarden-contracts.md sections 5 to 11, 17 and 22, independently
of tyr's Rust crypto: a disagreement between the two shows up as a failure of the driver.

Output discipline: only step names go to stdout and stderr. A failed request prints its method,
its path and its status, never a body, a token, a password, a seed or a key.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEVICE_NAME = "tyr-live-contract"

# Sent on the password grant only. 1.37.5 ignores them; 1.38.0 answers 400 without a client
# version (bitwarden-contracts.md section 15.2 item 1).
# The date of the rich item's history entry and password revision.
OLD_DATE = "2026-01-02T03:04:05.000000Z"

CLIENT_HEADERS = {"Bitwarden-Client-Name": "cli", "Bitwarden-Client-Version": "2026.11.0"}

# One entry per account. KDF numbers are above the floor of section 12 and inside the ceiling.
ACCOUNTS = [
    {
        "label": "pbkdf2",
        "email": "pbkdf2@example.invalid",
        "kdf": {"kind": "pbkdf2", "iterations": 600_000},
    },
    {
        "label": "argon2id",
        "email": "argon2id@example.invalid",
        "kdf": {"kind": "argon2id", "iterations": 3, "memory_mib": 16, "parallelism": 2},
    },
]

FOLDER_NAME = "tyr-fixture-folder"
ITEM_UNIQUE = "tyr-fixture-unique"
ITEM_DUP = "tyr-fixture-duplicate"
ITEM_RICH = "tyr-fixture-rich"
ITEM_BLOB = "tyr-fixture-blob"


class StepFailed(Exception):
    """A seeding step failed; the message holds no secret."""


def step(name):
    print(f"seed: {name}", flush=True)


# --- HTTP ------------------------------------------------------------------------------------


def request(
    base, method, path, *, json_body=None, form=None, token=None, accept_json=False, headers=None
):
    """Send one request. Returns the decoded JSON body, or the text for a non-JSON answer.

    Any HTTP error raises StepFailed carrying method, path and status only."""
    headers = {"User-Agent": "tyr-live-contract-seeder", **(headers or {})}
    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    elif form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if accept_json:
        headers["Accept"] = "application/json"
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as err:
        raise StepFailed(f"{method} {path} -> HTTP {err.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise StepFailed(f"{method} {path} -> no answer") from None
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return raw.decode()


# --- Cryptography (bitwarden-contracts.md sections 10 and 11) ---------------------------------


def b64(raw):
    return base64.b64encode(raw).decode()


def hkdf_expand(prk, info, length=32):
    """HKDF-Expand with SHA-256 (RFC 5869); length never exceeds one block here."""
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:length]


def master_key(password, email, kdf):
    normalised = email.strip().lower().encode()
    if kdf["kind"] == "pbkdf2":
        return hashlib.pbkdf2_hmac("sha256", password.encode(), normalised, kdf["iterations"], 32)
    return hash_secret_raw(
        secret=password.encode(),
        salt=hashlib.sha256(normalised).digest(),
        time_cost=kdf["iterations"],
        memory_cost=kdf["memory_mib"] * 1024,
        parallelism=kdf["parallelism"],
        hash_len=32,
        type=Type.ID,
        version=0x13,
    )


def password_hash(password, mkey):
    return b64(hashlib.pbkdf2_hmac("sha256", mkey, password.encode(), 1, 32))


def enc_string(plaintext, key):
    """A type 2 cipherstring: AES-256-CBC, PKCS#7, HMAC-SHA256 over iv || ciphertext."""
    if isinstance(plaintext, str):
        plaintext = plaintext.encode()
    enc_key, mac_key = key[:32], key[32:]
    iv = secrets.token_bytes(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    mac = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
    return f"2.{b64(iv)}|{b64(ciphertext)}|{b64(mac)}"


def dec_string(cipherstring, key):
    kind, _, rest = cipherstring.partition(".")
    if kind != "2":
        raise StepFailed("a cipherstring is not type 2")
    iv, ciphertext, mac = (base64.b64decode(part) for part in rest.split("|"))
    expected = hmac.new(key[32:], iv + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, mac):
        raise StepFailed("a cipherstring failed its MAC")
    decryptor = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return (unpadder.update(padded) + unpadder.finalize()).decode()


def stretch(mkey):
    return hkdf_expand(mkey, b"enc") + hkdf_expand(mkey, b"mac")


# --- Blob (bitwarden-contracts.md section 22.6) --------------------------------------------------


def cbor(value):
    """The subset of CBOR (RFC 8949) a blob needs, definite lengths only."""
    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return cbor_head(0, value) if value >= 0 else cbor_head(1, -1 - value)
    if isinstance(value, bytes):
        return cbor_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return cbor_head(3, len(raw)) + raw
    if isinstance(value, list):
        return cbor_head(4, len(value)) + b"".join(cbor(item) for item in value)
    if isinstance(value, dict):
        return cbor_head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    raise TypeError("no CBOR encoding")


def cbor_head(major, argument):
    if argument < 24:
        return bytes([major << 5 | argument])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if argument < 1 << (8 * size):
            return bytes([major << 5 | info]) + argument.to_bytes(size, "big")
    raise ValueError("too large for CBOR")


# Examples of RFC 8949 appendix A: a wrong encoder fails here, not as an unreadable item.
for _value, _hex in (
    (0, "00"),
    (23, "17"),
    (24, "1818"),
    (1000, "1903e8"),
    (1000000, "1a000f4240"),
    (-1, "20"),
    (-1000, "3903e7"),
    (bytes([1, 2, 3, 4]), "4401020304"),
    ("IETF", "6449455446"),
    ([1, [2, 3], [4, 5]], "8301820203820405"),
    ({1: 2, 3: 4}, "a201020304"),
    ({"a": 1, "b": [2, 3]}, "a26161016162820203"),
    (False, "f4"),
    (True, "f5"),
    (None, "f6"),
):
    if cbor(_value).hex() != _hex:
        raise AssertionError("the CBOR encoder differs from RFC 8949")


def blob_padding(raw, minimum):
    """At least one byte, each holding the number of padding bytes, up to `minimum` or more."""
    count = max(1, minimum - len(raw))
    return raw + bytes([count]) * count


def blob_data(plain, wrapping_key):
    """The `data` string of a login blob with an AES-256-GCM content-encryption key."""
    cek, key_id, nonce = secrets.token_bytes(32), secrets.token_bytes(16), secrets.token_bytes(12)
    # COSE_Key: symmetric, key id, A256GCM, decrypt only, the key.
    cose_key = {1: 4, 2: key_id, 3: 3, 4: [4], -1: cek}
    # Algorithm, content type, key id, content namespace, object namespace.
    protected = cbor(
        {1: 3, 3: "application/x.bitwarden.cbor-padded", 4: key_id, -80001: 1, -80002: 2}
    )
    content = {
        "version": "1",
        "content": {
            "name": plain["name"],
            "notes": plain["notes"],
            "typeData": {
                "type": "login",
                "username": plain["username"],
                "password": plain["password"],
                "totp": plain["totp"],
                "uris": [
                    {"uri": plain["uri"], "match": 3},
                    {"uri": plain["uri_other"], "match": None},
                ],
            },
        },
    }
    aad = cbor(["Encrypt0", protected, b""])
    sealed = AESGCM(cek).encrypt(nonce, blob_padding(cbor(content), 64), aad)
    return json.dumps(
        {
            "format_version": 1,
            "wrapped_cek": enc_string(blob_padding(cbor(cose_key), 65), wrapping_key),
            "envelope": b64(cbor([protected, {5: nonce}, sealed])),
        }
    )


# --- TOTP (RFC 6238, SHA-1, 30 s, 6 digits) -----------------------------------------------------


def totp_code(seed_b32, step_number):
    key = base64.b32decode(seed_b32.upper())
    digest = hmac.new(key, struct.pack(">Q", step_number), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def current_step():
    return int(time.time()) // 30


def wait_for_step_after(last_step):
    """Block until the TOTP window is later than last_step: the server refuses a code of a
    window it already accepted (bitwarden-contracts.md section 7.1)."""
    while current_step() <= last_step:
        time.sleep(0.5)
    return current_step()


# --- Server calls -------------------------------------------------------------------------------


def kdf_fields(kdf):
    if kdf["kind"] == "pbkdf2":
        return {"kdf": 0, "kdfIterations": kdf["iterations"]}
    return {
        "kdf": 1,
        "kdfIterations": kdf["iterations"],
        "kdfMemory": kdf["memory_mib"],
        "kdfParallelism": kdf["parallelism"],
    }


def rsa_keys(user_key):
    """The asymmetric key pair of section 17.1: a public key (SPKI DER, base64) and the private
    key (PKCS#8 DER) wrapped as a type 2 cipherstring under the user key."""
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_der = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    private_der = private.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return {"publicKey": b64(public_der), "encryptedPrivateKey": enc_string(private_der, user_key)}


def register(base, account):
    """Registration without mail (section 17.1)."""
    token = request(
        base,
        "POST",
        "/identity/accounts/register/send-verification-email",
        json_body={"email": account["email"]},
        accept_json=True,
    )
    mkey = account["_master_key"]
    body = {
        "email": account["email"],
        "emailVerificationToken": token,
        "masterPasswordHash": password_hash(account["password"], mkey),
        "key": enc_string(account["_user_key"], stretch(mkey)),
        "keys": rsa_keys(account["_user_key"]),
    }
    body.update(kdf_fields(account["kdf"]))
    request(base, "POST", "/identity/accounts/register/finish", json_body=body)


def sign_in(base, account, totp_step=None):
    """Prelogin check and the password grant, with a TOTP code when totp_step is given.

    Returns the token answer (a dict); the caller must not print it."""
    prelogin = request(
        base, "POST", "/identity/accounts/prelogin", json_body={"email": account["email"]}
    )
    expected = kdf_fields(account["kdf"])
    for field, value in expected.items():
        if prelogin.get(field) != value:
            raise StepFailed("prelogin does not return the registered KDF parameters")
    form = {
        "grant_type": "password",
        "username": account["email"],
        "password": password_hash(account["password"], account["_master_key"]),
        "scope": "api offline_access",
        "client_id": "cli",
        "deviceType": "25",
        "deviceName": DEVICE_NAME,
        "deviceIdentifier": account["_device"],
    }
    if totp_step is not None:
        form["twoFactorProvider"] = "0"
        form["twoFactorToken"] = totp_code(account["totp_seed"], totp_step)
    return request(base, "POST", "/identity/connect/token", form=form, headers=CLIENT_HEADERS)


def enable_totp(base, account, access_token):
    """Authenticator second factor (section 17.3). The server picks the seed."""
    answer = request(
        base,
        "POST",
        "/api/two-factor/get-authenticator",
        json_body={"masterPasswordHash": password_hash(account["password"], account["_master_key"])},
        token=access_token,
    )
    seed = answer["authenticator"]["key"]
    step_number = current_step()
    request(
        base,
        "POST",
        "/api/two-factor/authenticator",
        json_body={
            "key": seed,
            "token": totp_code(seed, step_number),
            "userVerificationToken": answer["userVerificationToken"],
        },
        token=access_token,
    )
    account["totp_seed"] = seed
    return step_number


def create_folder(base, account, access_token):
    answer = request(
        base,
        "POST",
        "/api/folders",
        json_body={"name": enc_string(FOLDER_NAME, account["_user_key"])},
        token=access_token,
    )
    return answer["id"]


def create_login(base, account, access_token, folder_id, item):
    """A login cipher (section 17.5). item["with_key"] chooses an item key or key: null."""
    user_key = account["_user_key"]
    if item["with_key"]:
        item_key = secrets.token_bytes(64)
        wrapped = enc_string(item_key, user_key)
        field_key = item_key
    else:
        wrapped = None
        field_key = user_key
    plain = item["plain"]
    login = {
        "username": enc_string(plain["username"], field_key),
        "password": enc_string(plain["password"], field_key),
        "totp": enc_string(plain["totp"], field_key) if plain["totp"] else None,
        "uris": (
            [{"uri": enc_string(plain["uri"], field_key), "match": item.get("uri_match")}]
            if plain["uri"]
            else []
        ),
    }
    body = {
        "type": 1,
        "name": enc_string(plain["name"], field_key),
        "notes": enc_string(plain["notes"], field_key) if plain["notes"] else None,
        "folderId": folder_id if item["in_folder"] else None,
        "key": wrapped,
        "login": login,
        "fields": [],
        "favorite": False,
        "reprompt": 0,
    }
    if item.get("rich"):
        body.update(rich_parts(plain, field_key))
        login["passwordRevisionDate"] = OLD_DATE
    answer = request(base, "POST", "/api/ciphers", json_body=body, token=access_token)
    return answer["id"]


def create_blob(base, account, access_token, folder_id, item):
    """A login stored as one blob (section 22): `data` and no `name` or `login`."""
    user_key = account["_user_key"]
    wrapped, wrapping_key = None, user_key
    if item["with_key"]:
        wrapping_key = secrets.token_bytes(64)
        wrapped = enc_string(wrapping_key, user_key)
    item["data"] = blob_data(item["plain"], wrapping_key)
    body = {
        "type": 1,
        "data": item["data"],
        "folderId": folder_id if item["in_folder"] else None,
        "key": wrapped,
        "favorite": False,
        "reprompt": 0,
    }
    answer = request(base, "POST", "/api/ciphers", json_body=body, token=access_token)
    return answer["id"]


def rich_parts(plain, key):
    """What `tyr item edit` must keep or extend: custom fields of the four kinds, one password
    history entry, `favorite` and `reprompt` (section 21.4)."""
    return {
        "fields": [
            {
                "type": field["type"],
                "name": enc_string(field["name"], key),
                "value": None if field["value"] is None else enc_string(field["value"], key),
                "linkedId": field["linkedId"],
            }
            for field in plain["fields"]
        ],
        "passwordHistory": [
            {"password": enc_string(plain["history_password"], key), "lastUsedDate": OLD_DATE}
        ],
        "favorite": True,
        "reprompt": 1,
    }


def verify_sync(base, account, access_token, user_id, folder_id, cipher_ids):
    sync = request(base, "GET", "/api/sync?excludeDomains=true", token=access_token)
    if sync["profile"]["id"] != user_id:
        raise StepFailed("sync returns another account")
    user_key = account["_user_key"]
    if dec_bytes(sync["profile"]["key"], stretch(account["_master_key"])) != user_key:
        raise StepFailed("sync returns another protected user key")
    folders = {f["id"]: dec_string(f["name"], user_key) for f in sync["folders"]}
    if folders != {folder_id: FOLDER_NAME}:
        raise StepFailed("sync folders differ from the seeded folder")
    by_id = {c["id"]: c for c in sync["ciphers"]}
    if set(by_id) != set(cipher_ids):
        raise StepFailed("sync ciphers differ from the seeded ciphers")
    for item in account["items"]:
        cipher = by_id[item["id"]]
        if item["with_key"] != (cipher["key"] is not None):
            raise StepFailed("sync item key presence differs from the seeded one")
        field_key = (
            dec_bytes(cipher["key"], user_key) if cipher["key"] is not None else user_key
        )
        plain = item["plain"]
        if (cipher["folderId"] == folder_id) != item["in_folder"]:
            raise StepFailed("sync folder membership differs from the seeded one")
        if item.get("blob"):
            # The server keeps the string as sent and no legacy field (section 22.3).
            if (cipher.get("data"), cipher["name"], cipher["login"]) != (item["data"], None, None):
                raise StepFailed("sync blob cipher differs from the seeded one")
            continue
        got = {
            "name": dec_string(cipher["name"], field_key),
            "username": dec_string(cipher["login"]["username"], field_key),
            "password": dec_string(cipher["login"]["password"], field_key),
        }
        for field in got:
            if got[field] != plain[field]:
                raise StepFailed("sync plaintext differs from the seeded plaintext")


def dec_bytes(cipherstring, key):
    """Like dec_string, for binary plaintexts (keys)."""
    _, _, rest = cipherstring.partition(".")
    iv, ciphertext, mac = (base64.b64decode(part) for part in rest.split("|"))
    expected = hmac.new(key[32:], iv + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, mac):
        raise StepFailed("a wrapped key failed its MAC")
    decryptor = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


# --- Fixture ------------------------------------------------------------------------------------


def random_secret(nbytes=18):
    return secrets.token_urlsafe(nbytes)


def random_totp_seed():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def build_items(label):
    return [
        {
            "ref": "unique",
            "with_key": True,
            "in_folder": True,
            # The exact rule (bitwarden-contracts.md section 19): only this very URL matches.
            "uri_match": 3,
            "plain": {
                "name": ITEM_UNIQUE,
                "username": f"{label}-unique-user",
                "password": random_secret(),
                "uri": "https://unique.example.invalid/login",
                "notes": f"notes {random_secret(9)}",
                "totp": random_totp_seed(),
            },
        },
        {
            "ref": "dup-a",
            "with_key": True,
            "in_folder": False,
            "plain": {
                "name": ITEM_DUP,
                "username": f"{label}-dup-a-user",
                "password": random_secret(),
                "uri": None,
                "notes": None,
                "totp": None,
            },
        },
        {
            "ref": "dup-b",
            "with_key": False,
            "in_folder": False,
            "plain": {
                "name": ITEM_DUP,
                "username": f"{label}-dup-b-user",
                "password": random_secret(),
                "uri": None,
                "notes": None,
                "totp": None,
            },
        },
        {
            "ref": "rich",
            "with_key": True,
            "in_folder": False,
            "rich": True,
            "plain": {
                "name": ITEM_RICH,
                "username": f"{label}-rich-user",
                "password": random_secret(),
                "uri": "https://rich.example.test/",
                "notes": f"notes {random_secret(9)}",
                "totp": None,
                "history_password": random_secret(),
                "fields": [
                    {"type": 0, "name": "text", "value": "plain value", "linkedId": None},
                    {"type": 1, "name": "hidden", "value": random_secret(), "linkedId": None},
                    {"type": 2, "name": "boolean", "value": "true", "linkedId": None},
                    {"type": 3, "name": "linked", "value": None, "linkedId": 100},
                ],
            },
        },
        {
            "ref": "blob",
            # One account wraps the blob's key under an item key, as official writers do, the
            # other under the user key (`key: null`): both paths meet a real server.
            "with_key": label == "pbkdf2",
            "in_folder": True,
            "blob": True,
            "plain": {
                "name": ITEM_BLOB,
                "username": f"{label}-blob-user",
                "password": random_secret(),
                # Base domains no other item's URI shares, so each selects this item alone.
                "uri": "https://blob.example.org/login",
                "uri_other": "https://blob.example.net/",
                "notes": f"notes {random_secret(9)}",
                "totp": random_totp_seed(),
            },
        },
    ]


def seed_account(base, spec):
    """Phase one: register, sign in, enable TOTP, create the data. Returns the account dict."""
    account = dict(spec)
    account["password"] = random_secret(24)
    account["_master_key"] = master_key(account["password"], account["email"], account["kdf"])
    account["_user_key"] = secrets.token_bytes(64)
    account["_device"] = "00000000-0000-4000-8000-" + secrets.token_hex(6)
    step(f"{spec['label']}: register")
    register(base, account)

    step(f"{spec['label']}: sign in without a second factor")
    token = sign_in(base, account)["access_token"]
    profile = request(base, "GET", "/api/sync?excludeDomains=true", token=token)["profile"]
    user_id = profile["id"]

    step(f"{spec['label']}: enable the second factor")
    account["_enable_step"] = enable_totp(base, account, token)

    step(f"{spec['label']}: create the folder and the items")
    account["_user_id"] = user_id
    folder_id = create_folder(base, account, token)
    account["_folder_id"] = folder_id
    account["items"] = build_items(spec["label"])
    for item in account["items"]:
        create = create_blob if item.get("blob") else create_login
        item["id"] = create(base, account, token, folder_id, item)
    return account


def verify_account(base, account):
    """Phase two, once the TOTP window moved on: sign in with the code and check /sync."""
    label = account["label"]
    step(f"{label}: sign in with the second factor")
    totp_step = wait_for_step_after(account["_enable_step"])
    token = sign_in(base, account, totp_step)["access_token"]
    account["_totp_step"] = totp_step
    step(f"{label}: check what /sync returns")
    verify_sync(
        base,
        account,
        token,
        account["_user_id"],
        account["_folder_id"],
        [item["id"] for item in account["items"]],
    )


def export(base, accounts):
    out = {"server": base, "accounts": {}}
    for account in accounts:
        out["accounts"][account["label"]] = {
            "email": account["email"],
            "password": account["password"],
            "totp_seed": account["totp_seed"],
            "totp_last_step": account["_totp_step"],
            "kdf": account["kdf"],
            "folder": FOLDER_NAME,
            "items": {
                item["ref"]: {"with_key": item["with_key"], "in_folder": item["in_folder"], **item["plain"]}
                for item in account["items"]
            },
        }
    return out


def main(argv):
    if len(argv) != 3:
        print("usage: seed.py <server-url> <output-json>", file=sys.stderr)
        return 2
    base, output = argv[1].rstrip("/"), argv[2]
    try:
        accounts = [seed_account(base, spec) for spec in ACCOUNTS]
        for account in accounts:
            verify_account(base, account)
        document = export(base, accounts)
    except StepFailed as err:
        print(f"seed: FAILED: {err}", file=sys.stderr)
        return 1
    except Exception as err:  # a bug in the seeder; the type only, a message could echo a secret
        print(f"seed: FAILED: unexpected {type(err).__name__}", file=sys.stderr)
        return 1
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(document, handle)
    print("seed: done", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
