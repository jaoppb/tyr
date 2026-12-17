# Local state

## 1. Purpose and scope

This document defines what `tyr` keeps on disk for the account and the session in `v0.1.0`: the
state directory, its files, their format, how they are read, written and deleted. It implements
`TM-DISK-1` to `TM-DISK-7` and the file half of `TM-MEM-4` of `threat-model.md`. The crates that
implement it are `tyr-identity-domain` and `tyr-vault-domain` (the models), `tyr-identity` (the
`LocalState` port), `tyr-vault` (the `SnapshotStore` port) and `tyr-store` (the files). Examples
use synthetic values only (`TM-LEAK-7`).

The configuration file (`config.toml`) is not state: it is user-authored, holds no secret and
lives under `XDG_CONFIG_HOME`. `cli-surface.md` section 13 specifies it.

## 2. The state directory

- **Location**: `$XDG_STATE_HOME/tyr`, else `$HOME/.local/state/tyr`, on Linux and macOS alike. An
  empty or relative `XDG_STATE_HOME` counts as unset. With neither usable the state is
  "unreadable" ([section 5](#5-errors)). No other variable and no flag moves it.
- **Rule** (`TM-DISK-5`): a real directory (not a symbolic link), owned by the user, mode exactly
  `0700`.
- `tyr` creates the last level with `0700` (exactly, whatever the umask) when it writes for the
  first time; the parents get the default mode. It never repairs the mode of a directory that
  exists and never deletes the directory on its own.
- The directory path and the file paths are PRIVATE (`TM-LEAK-2`): they are logged at debug level
  only.

## 3. The files

Every file has mode `0600` and is a JSON object with a `"version"` (`1`, except `vault.json`:
`2`). Unknown fields are ignored; any other version is "unreadable" (`vault.json` version 1 is the
one exception, below). The set of fields is closed by `TM-DISK-3`.

| File | Content | Lifetime |
| :-- | :-- | :-- |
| `account.json` | `server` (string), `email` (string), `device_id` (lower-case UUID), `ca_file` (absolute path or `null`) | Kept across logout |
| `session.json` | `refresh_token` (string), `kdf` (`{"kind": "pbkdf2", "iterations": N}` or `{"kind": "argon2id", "iterations": N, "memory_mib": N, "parallelism": N}`), `protected_key` (the protected user key, a type 2 cipherstring) | Deleted by logout |
| `vault.json` | The vault cache, below | Replaced by each sync, deleted by logout |

`session.json` is "the refresh token file" of `TM-MEM-4`. The KDF and the protected key are stored
because a refresh never re-delivers them and `tyr vault unlock` must work offline: it reads the
email, `kdf` and `protected_key`. `tyr vault status` reads `synced_at` from `vault.json`, and
`tyr item list`, `tyr item get`, `tyr item totp` and `tyr folder list` read the whole cache from it.

The access token has no place in any file, and no function of `tyr-store` accepts one
(`TM-DISK-4`).

### `vault.json`, the cache

Written by `tyr vault sync` only. It is `tyr`'s own document, not the raw `/sync` body: it holds
only the kept folders and login items (`bitwarden-contracts.md` section 9.1). Every encrypted
field is the server's cipherstring, parsed and written back as the same text by
`tyr-cipherstring`, never decrypted and never re-encrypted (`TM-DISK-1` read per field,
`TM-DISK-2`). Nothing else of the payload is stored: no `profile`, `collections`, `policies`,
`sends`, `domains`, no skipped cipher, and neither `favorite` nor `reprompt`.

```json
{
  "version": 2,
  "synced_at": "2026-01-15T10:30:00Z",
  "folders": [{"id": "<uuid>", "name": "<cipherstring>", "revision_date": "<text>"}],
  "items": [{
    "id": "<uuid>", "folder_id": null, "revision_date": "<text>",
    "key": null, "name": "<cipherstring>", "notes": null,
    "username": null, "password": null, "totp": null,
    "uris": [{"uri": "<cipherstring>", "match": null}]
  }]
}
```

`folder_id`, `key`, `notes`, `username`, `password` and `totp` are `null` or a value. `match` is
the URI's match rule (`bitwarden-contracts.md` section 19): `null`, or an integer from 0 to 255, as
the server sent it. A file of `version` 1 (written by `v0.1.0`, with a bare cipherstring per URI)
is read as no cache: the commands that need it answer `not_synced`, and `tyr vault sync`
replaces it. Any other version is unreadable. The
plaintext in the file is the format version, the time of the last sync (`synced_at`: the local
clock in UTC, whole seconds, taken when the snapshot is built for writing), the item and folder
UUIDs and the revision dates (`TM-DISK-3`). An entry of the file that does not parse makes the
whole file "unreadable". The size limit of this file is 64 MiB.

Who writes each field, and when:

| Field | Written by | When |
| :-- | :-- | :-- |
| `server`, `email` | `tyr auth login` | At a successful login, from the flags, else the stored values, else (the email only) the prompt |
| `device_id` | `tyr auth login` | At the first successful login: 16 random bytes from the OS, formatted as a version 4 UUID (`TM-ASSET-2`). Every later login reuses it, so the server sees one device |
| `ca_file` | `tyr auth login` | At a successful login: the absolute path of `--ca-file`. When the command names a server, exactly what it says (none if absent); otherwise the flag if given, else the stored one |
| `refresh_token`, `kdf`, `protected_key` | `tyr auth login` | At a successful login, after the agent holds the key. A token refresh (`tyr vault sync`) replaces the token and keeps the other two |
| the whole of `vault.json` | `tyr vault sync` | After a successful fetch whose `profile.key` matches the session's protected key |

Login writes `account.json`, then `session.json`, and only once the agent holds the key: a login
that fails earlier leaves both files as they were.

**Logged in** means `session.json` exists. A `session.json` without an `account.json` is
"unreadable".

## 4. Reading, writing, deleting

- **Read** (`TM-DISK-7`): check the directory rule, open the file without following a symbolic
  link, then check on the open file: a regular file, owned by the user, with no group or other
  permission bit. Anything else is "unsafe". At most 64 KiB is read (`vault.json`: 64 MiB, with
  the buffer sized from the file size). A missing directory or file is "absent", not an error.
- **Write** (`TM-DISK-6`): create `.<name>.tmp.<pid>` in the same directory with `create_new` and
  mode `0600` (so `TM-DISK-5` holds from creation), write, `fsync`, rename over the target, then
  `fsync` the directory (best effort). On failure the temporary file is removed and the old file
  is untouched.
- **Delete**: `unlink` of `session.json` and of any leftover `.session.json.tmp.*`; the cache is
  deleted the same way (`vault.json` and `.vault.json.tmp.*`). A missing file is fine. `unlink` is
  not a secure erase (`TM-MEM-4`). At logout the order is: lock, delete the cache, delete the
  session last, so a logout that stopped halfway is still logged in and can be run again.

A `tyr` killed between the creation and the rename leaves a `0600` temporary file with the token
until the next logout.

## 5. Errors

| State | Meaning | CLI result |
| :-- | :-- | :-- |
| Absent | no directory or no file | not an error: no account, or logged out |
| Unsafe | a directory or file fails the rules of section 2 or 4 | `internal`, exit 1, message `state_unsafe` |
| Unreadable | corrupt JSON, another `version`, a session without an account, a file over its limit (64 KiB; `vault.json`: 64 MiB), no usable directory | `internal`, exit 1, message `state_unreadable` |

Every command that reads the state fails this way on an unsafe or unreadable state, `tyr vault
status` (the cache), `tyr vault unlock`, `tyr item list`, `tyr item get`, `tyr item totp` and
`tyr folder list` among them; `tyr vault lock` never reads it. For the last four an absent
`vault.json` with a logged-in account is `not_synced`, exit 14, not "not an error": they have
nothing to list.

The errors carry no path and no file content (`TM-LEAK-1`, `TM-LEAK-2`).
