# Local state

## 1. Purpose and scope

This document defines what `tyr` keeps on disk for the account and the session: the state directory,
its files, their format, how they are read, written and deleted, and the lock that serialises the
commands that change them (section 6), and what a write does to the cache (section 7). It
implements `TM-DISK-1` to `TM-DISK-7`, `TM-DISK-11` and
the file half of `TM-MEM-4` of `threat-model.md`. The crates that implement it are
`tyr-identity-domain` and `tyr-vault-domain` (the models), `tyr-identity` (the `LocalState` port),
`tyr-vault` (the `SnapshotStore` port), `tyr-cipher-json` (the read of a raw cipher, section 3) and
`tyr-store` (the files and the lock). Examples use synthetic values only (`TM-LEAK-7`).

`v0.3.0` changed `vault.json` (version 3, below) and added the state lock. The cache is read and
written behind one module of `tyr-store`, so that a later change of its store stays cheap. The
spike #150 looked for a better store and kept JSON ([`state-store.md`](state-store.md)).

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

Every file has mode `0600`. Each but `lock` is a JSON object with a `"version"` (`1`, except
`vault.json`: `3`). Unknown fields are ignored; any other version is "unreadable" (`vault.json`
versions 1 and 2 are the exception, below). The set of fields is closed by `TM-DISK-3`.

| File | Content | Lifetime |
| :-- | :-- | :-- |
| `account.json` | `server` (string), `email` (string), `device_id` (lower-case UUID), `ca_file` (absolute path or `null`) | Kept across logout |
| `session.json` | `refresh_token` (string), `kdf` (`{"kind": "pbkdf2", "iterations": N}` or `{"kind": "argon2id", "iterations": N, "memory_mib": N, "parallelism": N}`), `protected_key` (the protected user key, a type 2 cipherstring) | Deleted by logout |
| `vault.json` | The vault cache, below | Replaced by each sync, deleted by logout |
| `lock` | Nothing: an empty file whose `flock` is the state lock (section 6), mode `0600` | Created on first use, never deleted, kept across logout |

`session.json` is "the refresh token file" of `TM-MEM-4`. The KDF and the protected key are stored
because a refresh never re-delivers them and `tyr vault unlock` must work offline: it reads the
email, `kdf` and `protected_key`. `tyr vault status` reads `synced_at` from `vault.json`, and
`tyr item list`, `tyr item get`, `tyr item totp` and `tyr folder list` read the whole cache from it.
A password is never a field of any of these files.

The access token has no place in any file, and no function of `tyr-store` accepts one
(`TM-DISK-4`).

### `vault.json`, the cache

Written by `tyr vault sync` and by the write commands (section 7). It is `tyr`'s own document around
the server's cipher objects: the kept folders as `tyr` parses them, and **every cipher object of
`/sync` exactly as the server sent it** (`bitwarden-contracts.md` sections 9 and 9.1). Every
encrypted field is the server's cipherstring, never decrypted and never re-encrypted (`TM-DISK-1`,
`TM-DISK-2`). Nothing else of the payload is stored: no `collections`, `policies`, `sends`,
`domains`, and of the `profile` only `id`.

```json
{
  "version": 3,
  "synced_at": "2026-01-15T10:30:00Z",
  "user_id": "<uuid>",
  "folders": [{"id": "<uuid>", "name": "<cipherstring>", "revision_date": "<text>"}],
  "ciphers": [<the cipher object as the server sent it>, ...]
}
```

- **`ciphers`**: each element is the byte slice of the `/sync` body that holds one cipher object.
  It is copied, not parsed and written again, so the key order, the spacing and the fields `tyr`
  does not know are untouched, and the file stays valid JSON. Every cipher is kept: every type
  (login, secure note, card, identity, SSH key), organization ciphers and trashed ones. There is
  no `items` array. In the code a raw cipher is an opaque text value of `tyr-vault-domain`;
  `tyr-api` only cuts it out of the body and `tyr-store` only writes and reads it, neither
  reads a field of it. Every JSON operation on it lives in `tyr-cipher-json` (`crate-layout.md`
  section 3).
- **`folders`**: as in version 2: `id`, `name` (a cipherstring) and `revision_date`.
- **`user_id`**: the user's UUID, from `profile.id` of every `/sync` (`bitwarden-contracts.md`
  section 9), or `null` when it is missing or not a UUID. It is what a create sends as
  `encryptedFor` (`bitwarden-contracts.md` sections 17.5 and 21.10): `tyr item create` finds
  `null` and answers `not_synced` (exit 14, `cli-surface.md` section 3.18), so that a sync, which
  writes it, comes first. `session.json` and `account.json` stay at version 1.
- **`synced_at`**: the local clock in UTC, whole seconds, taken when the snapshot is built for
  writing.

**The read view.** The personal, untrashed login items (with `--trash` of `tyr item list`, the
trashed ones) that `tyr item list`, `tyr item get`, `tyr item totp` read are never stored. They are
derived on every read from the raw objects with the skip and drop rules of
`bitwarden-contracts.md` section 9.1, by `tyr-cipher-json`: the fields it reads are `id`, `type`,
`organizationId`, `deletedDate`, `folderId`, `revisionDate`, `key`, `name`, `notes` and the
`login` object (`username`, `password`, `totp`, `uris` with their `match`). The same derivation
runs at sync, over the body just fetched, to produce the counts and to decide "not understood": a
known field of the wrong JSON type in a cipher that would be kept makes the sync fail and keeps the
previous cache, as in `v0.2.0`. `tyr vault sync` still counts as `items` the derived personal
untrashed logins. The cost of a read grows with the size of the vault, which the limit below
bounds.

**Blob ciphers.** Vaultwarden `1.38.0` can return a cipher whose `data` holds the whole content and
whose `name` is `null` (`bitwarden-contracts.md` section 15.2 item 4; the shape is spike #148's).
Such a cipher is kept like any other, exactly as sent. The detection rule is that of
`bitwarden-contracts.md` section 22.4: a cipher is a blob cipher when its `data` is a JSON string
whose top-level object has the key `format_version`, checked on the raw object after the skip
rules of section 9.1 (type 1, no organization). A damaged legacy cipher with a `null` name is not
a blob and is counted as damaged. A `data` that is not a string, is not JSON or has no
`format_version` is not a blob. A **readable** blob (section 22.7, a check of the container that
needs no key, #152) is in the read view, trashed or not, like any login; its content is opened by
the agent when a command reads it (`ipc-contract.md` section 6.10), and nothing opened is stored.
Any other blob is left out of the read view and counted on its own: apart from the damaged
entries, with its own warning of `tyr vault sync`, the count only (for example
`N items are stored in a format tyr cannot read yet and were left out`). The read commands stay
silent about it, as they are about dropped entries. **No write sends a body to a blob cipher**:
`item edit` is refused before any request (`read_only_format` or `unreadable_format`, exit 19,
`cli-surface.md` section 8), because a legacy update destroys the blob (`bitwarden-contracts.md`
section 22.5); `tyr` never writes a blob. Trash, restore and purge send no body and are allowed.

**Unreadable.** `vault.json` is unreadable when it is not valid JSON of the shape above, an element
of `ciphers` is not a JSON object, or a folder entry does not parse. A cipher the read view cannot
derive does not make the file unreadable.

**Versions and the downgrade.** A file of `version` 1 (`v0.1.0`, a bare cipherstring per URI) or 2
(`v0.2.0`, an `items` array of parsed items) is read as no cache: the commands that need it answer
`not_synced`, and `tyr vault sync` replaces it with a version 3 file. Any other version is
unreadable. `v0.2.x` does the reverse: it reads a version 3 file as unreadable
(code `internal`, exit 1, the unreadable-state message), as it does any version it does not know.
Checked with the released `v0.2.0` binary against a Vaultwarden `1.37.5`, with a synthetic
version 3 `vault.json` under a
valid session: `tyr vault status`, `tyr item list` and `tyr folder list` answered `tyr: the tyr
state is unreadable. Remove the state directory and log in again.`, exit 1, and **`tyr vault sync`
recovers**: it ignores the old cache, fetches and writes a version 2 file, exit 0 (a version 3
file is then gone and the next `v0.3.x` sync writes version 3 again). `tyr auth logout` also works
(it deletes the cache without reading it) and is the way back when the server is unreachable.

**Size limit.** 64 MiB, on read and on write. A snapshot that would be written over the limit
fails the sync and keeps the previous cache.

The plaintext in the file is the format version, the time of the last sync, the user id, the item
and folder UUIDs and the revision dates, and what the server's own cipher objects carry in clear:
the cipher type, the `organizationId`, `folderId`, `deletedDate`, `reprompt`, `favorite` and the
other plaintext fields of the object, the URIs' match rules (`TM-DISK-3`). Every cipher object is
the server's own text; `TM-DISK-1` is read per cipher object now.

Who writes each field, and when:

| Field | Written by | When |
| :-- | :-- | :-- |
| `server`, `email` | `tyr auth login` | At a successful login, from the flags, else the stored values, else (the email only) the prompt |
| `device_id` | `tyr auth login` | At the first successful login: 16 random bytes from the OS, formatted as a version 4 UUID (`TM-ASSET-2`). Every later login reuses it, so the server sees one device |
| `ca_file` | `tyr auth login` | At a successful login: the absolute path of `--ca-file`. When the command names a server, exactly what it says (none if absent); otherwise the flag if given, else the stored one |
| `refresh_token`, `kdf`, `protected_key` | `tyr auth login` | At a successful login, after the agent holds the key. A token refresh (`tyr vault sync`) replaces the token and keeps the other two |
| the whole of `vault.json` (`user_id` included) | `tyr vault sync`, and the follow-up sync of a write | After a successful fetch whose `profile.key` matches the session's protected key, under the state lock |
| one cipher entry, or one folder entry, of `vault.json` | a write command | After a successful write whose answer is the full object (section 7), under the state lock the write holds; `synced_at` and `user_id` are untouched |

Login writes `account.json`, then `session.json`, and only once the agent holds the key: a login
that fails earlier leaves both files as they were.

**Logged in** means `session.json` exists. A `session.json` without an `account.json` is
"unreadable".

## 4. Reading, writing, deleting

- **Read** (`TM-DISK-7`): check the directory rule, open the file without following a symbolic
  link, then check on the open file: a regular file, owned by the user, with no group or other
  permission bit. Anything else is "unsafe". At most 64 KiB is read (`vault.json`: 64 MiB, with
  the buffer sized from the file size). The `lock` file is opened and checked the same way and is
  never read. A missing directory or file is "absent", not an error.
- **Write** (`TM-DISK-6`): create `.<name>.tmp.<pid>` in the same directory with `create_new` and
  mode `0600` (so `TM-DISK-5` holds from creation), write, `fsync`, rename over the target, then
  `fsync` the directory (best effort). On failure the temporary file is removed and the old file
  is untouched.
- **Delete**: `unlink` of `session.json` and of any leftover `.session.json.tmp.*`; the cache is
  deleted the same way (`vault.json` and `.vault.json.tmp.*`). A missing file is fine. `unlink` is
  not a secure erase (`TM-MEM-4`). At logout the order is: take the state lock (section 6), lock
  the agent, delete the cache, delete the session last, so a logout that stopped halfway is still
  logged in and can be run again. `lock` itself is never deleted.

A `tyr` killed between the creation and the rename leaves a `0600` temporary file with the token
until the next logout.

## 5. Errors

| State | Meaning | CLI result |
| :-- | :-- | :-- |
| Absent | no directory or no file | not an error: no account, or logged out |
| Unsafe | a directory or file fails the rules of section 2 or 4 | `state_unsafe`, exit 22 |
| Unreadable | corrupt JSON, another `version`, a session without an account, a file over its limit (64 KiB; `vault.json`: 64 MiB), no usable directory | `state_unreadable`, exit 22 |

The lock gives one more result, `state_busy` (section 6), which is not a state of a file.

Every command that reads the state fails this way on an unsafe or unreadable state, `tyr vault
status` (the cache), `tyr vault unlock`, `tyr item list`, `tyr item get`, `tyr item totp` and
`tyr folder list` among them; `tyr vault lock` never reads it. For the last four an absent
`vault.json` with a logged-in account, and a `vault.json` of version 1 or 2, is `not_synced`,
exit 14, not "not an error": they have nothing to list.

The errors carry no path and no file content (`TM-LEAK-1`, `TM-LEAK-2`).

## 6. The state lock

`TM-DISK-11`. One exclusive advisory lock serialises the commands that change what the state
directory says about the account (`session.json`, `account.json`, `vault.json`) or hand a key to
the agent. It is defined here once; `cli-surface.md` names it in the commands that take it.

- **The file.** `lock` in the state directory, mode `0600`, created on first use (the directory is
  created `0700` as for a first write). It is opened without following a symbolic link and checked
  as section 4 checks a file. The lock is an exclusive `flock(2)`. The file is never deleted, is
  kept across logout, and its content is empty and means nothing.
- **A lock left by a killed process means nothing.** The kernel released the lock when the process
  died; the file that remains is the same empty file.
- **The wait bound.** 45 seconds (a request to the server times out at 30). A process that cannot
  take the lock waits at most that long, and prints nothing while it waits. It is the longest any
  command waits behind a hung write.
- **Giving up.** The command fails with `code` `state_busy`, exit `18`, class "State busy"
  (`cli-surface.md` section 8), message `tyr: another tyr command is changing the state. Run the
  command again.` It changed nothing on disk and can be run again unchanged. A `tyr auth logout` that
  gives up may already have locked the agent (it locks before it takes the lock, `cli-surface.md`
  section 3.2), the safe direction: no key stays where the disk still says the account is logged
  in. The
  reason for a number of its own: it is the only failure that is safe to run again as it is and is
  neither a server, a usage nor an internal fault, so a script must tell it apart.
- **Tests only.** The environment variable `TYR_STATE_LOCK_WAIT_MS` shortens the wait bound
  (milliseconds, at most 45000; any other value is ignored). It is not in `--help` and is not a
  user setting.

**Who takes it.** A command that changes the account's state on disk, or gives a key to the agent:
`tyr vault sync`, the write commands, `tyr auth logout`, `tyr auth login`, and every unlock
(`tyr vault unlock`, and the unlock that a read or a write command does on a locked vault). The
pure readers (`tyr vault status`, `tyr item list`, `tyr item get`, `tyr item totp`,
`tyr folder list`, `tyr auth status`) and `tyr vault lock` never take it. A command takes it
**once**, never while a prompt is open, and never while it already holds it: a sync run inside a
holder (the follow-up sync of a write, the first sync of `auth login`) runs under the holder's
lock. What a command decided before it took the lock it **reads again under it**.

| Command | Takes the lock | Holds it until |
| :-- | :-- | :-- |
| `tyr vault sync` | first, then reads the session and the cache | the rename of `vault.json` ends. A sync that waited behind a logout finds no session and stops (`not_logged_in`) |
| a write | after its checks and prompts (below), once | the cache update, a follow-up sync included |
| `tyr auth logout` | first; then it locks the agent (it may also lock it before: the lock under the state lock is the one that counts, so an unlock that was waiting cannot hand the key back after the logout), deletes the cache, deletes the session | the session is deleted |
| `tyr auth login` | after the prompt and the server sign-in; checks under it that no session exists (`already_logged_in` otherwise) | from before the key reaches the agent until `session.json` is written and the first sync has ended |
| an unlock | after its prompt; reads the account and the session again | the `unlock` request is answered; each attempt of the retry loop takes it anew |

**The sequence of a write**, step by step (the commands are in `cli-surface.md` sections 3.18 to
3.26, which write the order out per command):

1. The checks that need no lock, and every prompt, with no lock held: first its unlock on a
   locked vault (the unlock row above, which takes and releases the lock on its own), then its
   secrets.
2. The state lock, once.
3. The account, the session and the cache are read again. The write goes on only if the email, the
   KDF and the protected key equal what it read before the prompts; otherwise `not_logged_in` and
   nothing was sent.
4. The selector and the refusals of the item rules are resolved again against the cache just read.
5. `encrypt`, the request to the server and the cache update (section 7), a follow-up sync
   included, under that one hold.

A write on a locked vault therefore never waits on its own lock, and a `vault sync` is not delayed
by a write's open prompt.

**Login.** A login is refused while a session exists, and any cache left from before a login is
deleted first, so one account's cache is never under another's session. Two logins at once cannot
overwrite each other: the second finds the session under the lock and answers `already_logged_in`.
When the bound passes, or that check fails, nothing was given to the agent and nothing is written.

**Unlock.** After the password was typed, an unlock may wait up to the bound behind a write, with no
output, and then fail with `state_busy`. Under the lock it reads the account and the session again
and sends `unlock` only if the email, the KDF and the protected key are what it read before the
prompt; otherwise it is `not_logged_in`, with the message "the account changed while the prompt was
open", and nothing reaches the agent.

**Logout** that cannot take the lock within the bound fails with `state_busy`, leaves the disk as
it was, and can be run again. A write in flight can never recreate a cache after a logout, and no
key of the account stays in the agent.

## 7. The cache after a write

Decided in #132 (D3). A write never rewrites a cached object locally: what enters the cache is
bytes the server sent, so `TM-DISK-1` holds. Everything below happens under the one hold of the
state lock that the write took (section 6), after the request was answered.

| Write | Answer (`bitwarden-contracts.md` 21.7) | Cache |
| :-- | :-- | :-- |
| `item create`, `item edit`, `item restore` | the full cipher object | the answer's bytes replace the entry of that `id` in `ciphers`, or are added after the last one |
| `folder create`, `folder rename` | the folder object (`id`, `name`, `revisionDate`) | the folder entry of that `id` is replaced or added, as `tyr` parses it |
| `item delete --permanent` | empty | the entry of that `id` is removed |
| `item delete` (the trash), `folder delete` | empty | an ordinary sync inside the command (it runs under the hold and never takes the lock again) |
| any `2xx` of another shape | not what the write expects | an ordinary sync inside the command |

- **A replaced or added entry** is a byte slice cut from the answer exactly as a sync cuts one from
  `/sync`, so the file stays what a sync would have written (the answers and `/sync` come from the
  same function of the server, 21.7). The file is written atomically as always (section 4) and
  must stay within the size limit; a write that would exceed it keeps the previous file and is
  handled as a failed cache update below.
- **Nothing else moves.** `synced_at` and `user_id` are not changed by a patch; a follow-up sync
  moves `synced_at` like any sync. The read view is derived from the new bytes on the next read.
- **A rejected write** (`write_rejected`, exit 20) applied nothing: the cache is left as it was,
  then the one ordinary sync of the command replaces it, under the same hold.
- **An unknown outcome** (`outcome_unknown`, exit 21) changes nothing and syncs nothing: the
  state lock is released and the next `tyr vault sync` is the way to see what the server did.
- **A write the server accepted** whose cache update or follow-up sync failed is a success: exit 0,
  the document of `cli-surface.md` section 7, and one warning on stderr: `the change was saved, but
  the local cache could not be updated. Run: tyr vault sync`. The cache may then lag the server
  until a sync, as it can at any time.
- **After a logout** nothing is written: a write waits for the lock, reads the session again and
  finds none (section 6).
