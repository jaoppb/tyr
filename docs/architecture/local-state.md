# Local state

## 1. Purpose and scope

This document defines what `tyr` keeps on disk for the account and the session in `v0.1.0`: the
state directory, its files, their format, how they are read, written and deleted. It implements
`TM-DISK-3` to `TM-DISK-7` and the file half of `TM-MEM-4` of `threat-model.md`. The crates that
implement it are `tyr-identity-domain` (the model), `tyr-identity` (the `LocalState` port) and
`tyr-store` (the files). Examples use synthetic values only (`TM-LEAK-7`).

The vault cache is not defined here yet: the issue that adds the cache (#35) adds its file to this
document first, and adds its deletion to `tyr auth logout`.

## 2. The state directory

- **Location**: `$XDG_STATE_HOME/tyr`, else `$HOME/.local/state/tyr`, on Linux and macOS alike. An
  empty or relative `XDG_STATE_HOME` counts as unset. With neither usable the state is
  "unreadable" ([section 5](#5-errors)). No other variable and no flag moves it.
- **Rule** (`TM-DISK-5`): a real directory (not a symbolic link), owned by the user, mode exactly
  `0700`.
- `tyr` creates the last level with `0700` when it writes for the first time; the parents get the
  default mode. It never repairs a mode and never deletes the directory on its own.
- The directory path and the file paths are PRIVATE (`TM-LEAK-2`): they are logged at debug level
  only.

## 3. The files

Both files have mode `0600` and are JSON objects with `"version": 1`. Unknown fields are ignored;
any other version is "unreadable". The set of fields is closed by `TM-DISK-3`.

| File | Content | Lifetime |
| :-- | :-- | :-- |
| `account.json` | `server` (string), `email` (string), `device_id` (lower-case UUID), `ca_file` (absolute path or `null`) | Kept across logout |
| `session.json` | `refresh_token` (string), `kdf` (`{"kind": "pbkdf2", "iterations": N}` or `{"kind": "argon2id", "iterations": N, "memory_mib": N, "parallelism": N}`), `protected_key` (the protected user key, a type 2 cipherstring) | Deleted by logout |

`session.json` is "the refresh token file" of `TM-MEM-4`. The KDF and the protected key are stored
because a refresh never re-delivers them and `tyr vault unlock` must work offline.

The access token has no place in either file, and no function of `tyr-store` accepts one
(`TM-DISK-4`).

Who writes each field, and when:

| Field | Written by | When |
| :-- | :-- | :-- |
| `server`, `email` | `tyr auth login` | At a successful login, from the flags, else the stored values, else (the email only) the prompt |
| `device_id` | `tyr auth login` | At the first successful login: 16 random bytes from the OS, formatted as a version 4 UUID (`TM-ASSET-2`). Every later login reuses it, so the server sees one device |
| `ca_file` | `tyr auth login` | At a successful login: the absolute path of `--ca-file`. When the command names a server, exactly what it says (none if absent); otherwise the flag if given, else the stored one |
| `refresh_token`, `kdf`, `protected_key` | `tyr auth login` | At a successful login, after the agent holds the key. A token refresh (#35) replaces the token and keeps the other two |

Login writes `account.json`, then `session.json`, and only once the agent holds the key: a login
that fails earlier leaves both files as they were.

**Logged in** means `session.json` exists. A `session.json` without an `account.json` is
"unreadable".

## 4. Reading, writing, deleting

- **Read** (`TM-DISK-7`): check the directory rule, open the file without following a symbolic
  link, then check on the open file: a regular file, owned by the user, with no group or other
  permission bit. Anything else is "unsafe". At most 64 KiB is read. A missing directory or file
  is "absent", not an error.
- **Write** (`TM-DISK-6`): create `.<name>.tmp.<pid>` in the same directory with `create_new` and
  mode `0600` (so `TM-DISK-5` holds from creation), write, `fsync`, rename over the target, then
  `fsync` the directory (best effort). On failure the temporary file is removed and the old file
  is untouched.
- **Delete**: `unlink` of `session.json` and of any leftover `.session.json.tmp.*`. A missing
  file is fine. `unlink` is not a secure erase (`TM-MEM-4`).

A `tyr` killed between the creation and the rename leaves a `0600` temporary file with the token
until the next logout.

## 5. Errors

| State | Meaning | CLI result |
| :-- | :-- | :-- |
| Absent | no directory or no file | not an error: no account, or logged out |
| Unsafe | a directory or file fails the rules of section 2 or 4 | `internal`, exit 1, message `state_unsafe` |
| Unreadable | corrupt JSON, another `version`, a session without an account, a file over 64 KiB, no usable directory | `internal`, exit 1, message `state_unreadable` |

The errors carry no path and no file content (`TM-LEAK-1`, `TM-LEAK-2`).
