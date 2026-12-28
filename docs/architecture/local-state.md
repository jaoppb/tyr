# Local state

## 1. Purpose and scope

This document defines what `tyr` keeps on disk for each account and its session: the state
directory, its profiles (section 2.1), their files, their format, how they are read, written and
deleted, what serialises the operations that change them (section 6), what a write does to the
cache (section 7), what the agent does with the directory when it starts (section 8), and how a
directory written by `v0.3.0` is taken over (section 9). It implements `TM-DISK-1` to
`TM-DISK-7`, `TM-DISK-11` and the file half of `TM-MEM-4` of `threat-model.md`, inside
`TM-MEM-14`. Examples use synthetic values only (`TM-LEAK-7`).

**From `v0.4.0` the agent is the only process that opens the state directory** (`TM-DISK-9`;
D1 and D13 of #44). Every reader and every writer named below is `tyr-agent`. The CLI opens
nothing in the directory, takes no lock and holds no token: it reaches the account, the session
and the cache through use-case requests only (`ipc-contract.md`). "A command reads" or "a command
writes" in this document means that the agent does it while it serves that command's request.

**An account is a named profile** (#66, M1 to M11; `ipc-contract.md` section 6.1, `cli-surface.md`
section 14). One agent holds up to 8 of them, all live at once. Everything this document says
about "the account", "the session", "the cache", "the key" and what serialises their changes is
**per profile**, and no profile ever waits for another; the exceptions are named where they
occur: the state directory and its `lock` file, the profile table and the turn at the KDF are
one per agent. The account of `v0.1.0` to `v0.3.0` is the profile `default`.

**`v0.5.0` splits the agent** into a supervisor and one worker per profile (designed in #237,
`ipc-contract.md` section 11). What it changes here is marked "from #240" or "from `v0.5.0`";
**until #240 the one agent of `v0.4.0` is what runs** and the rest of the text holds as written.
From #240 the supervisor holds the `lock` file and the profile table and migrates `default`; a
worker opens the files of its one profile and does everything else this document says about them.
Section 10.4 says which story brings what.

The crates that implement it, as `crate-layout.md` sections 4 and 5 place them, are all on the
agent side:

| Crate | What it holds of this document |
| :-- | :-- |
| `tyr-identity-domain`, `tyr-vault-domain` | The models: the account, the session, the snapshot, a raw cipher |
| `tyr-identity` | The `LocalState` port (the account and the session) and the sign-in, sign-out and unlock use cases |
| `tyr-vault` | The `SnapshotStore` port (the cache) and the sync, read and write use cases |
| `tyr-cipher-json` | The read of a raw cipher (section 3) |
| `tyr-store` | The directories of the profiles, the files, the `lock` file, and the copy of the account, the session and the cache of each profile that the agent keeps in memory and writes through (section 4) |
| `tyr-agent-server` | The profile table and, per profile, the queue, the commit lock, the account epoch and the account stamp (section 6): it owns the tasks |
| `tyr-key-bridge` | The key slots, one per profile, each filled by an unlock only under the epoch it started with, and the one turn at the KDF (section 6) |
| `tyr-agent` | The start sequence of section 8. The wiring is in `tyr-agent-worker` since #238, which `tyr-agent` includes until #240 |

The move landed in several stories. This document describes the final regime, that of `v0.4.0`:
for the `default` profile it held from #196, and for the named profiles from #208. Section
10 records which rules held after each story before that.

`v0.3.0` changed `vault.json` (version 3, below) and added the state lock. `v0.4.0` changes no
file format and no field. The spike #150 looked for a better store and kept JSON
([`state-store.md`](state-store.md)), on the condition that the agent holds the parsed cache in
memory; section 4 is how.

The configuration file (`config.toml`) is not state: it is user-authored, holds no secret and
lives under `XDG_CONFIG_HOME`. `cli-surface.md` section 13 specifies it.

## 2. The state directory

- **Location**: `$XDG_STATE_HOME/tyr`, else `$HOME/.local/state/tyr`, on Linux and macOS alike. An
  empty or relative `XDG_STATE_HOME` counts as unset. With neither usable the state is
  "unreadable" ([section 5](#5-errors)). No other variable and no flag moves it.
- **Rule** (`TM-DISK-5`): a real directory (not a symbolic link), owned by the user, mode exactly
  `0700`. The same rule binds `profiles` and every directory of a profile (section 2.1).
- The agent creates the last level with `0700` (exactly, whatever the umask) when it starts, to
  take the lock of section 6; the parents get the default mode. It never repairs the mode of a
  directory that exists and never deletes the directory on its own.
- The directory belongs to the running agent. Removing it under a healthy agent is not supported:
  the agent keeps its copy in memory and its lock on a file that is gone. Sign out, or stop the
  agent, first.
- The directory path and the file paths are PRIVATE (`TM-LEAK-2`): they are logged at debug level
  only.

### 2.1 Profiles

M7 of #66. A profile is one account under a name (`ipc-contract.md` section 6.1): 1 to 32
characters of `a-z`, `0-9`, `-` and `_`, starting with a letter or a digit.

```text
$XDG_STATE_HOME/tyr/            0700   the state directory
  lock                                 one for the whole directory (section 6.1)
  account.json session.json vault.json the profile default
  profiles/                     0700
    work/                       0700   the profile work
      account.json session.json vault.json
```

- **`default` stays where the single account of `v0.3.0` is**: its three files are in the state
  directory itself. There is no migration, and an older `tyr` still finds them (section 9).
  This holds until #240 (M7 of #66).
- **A named profile** has the same three files (section 3), in `profiles/<name>/`. Nothing is
  shared between two profiles: each has its own `account.json`, and so its own device
  identifier, also when two profiles are signed in to the same account.
- **A profile exists** when its `account.json` exists. Only a sign-in creates one: it creates
  `profiles` and `profiles/<name>` with `0700` exactly, at its commit (section 6.5). A sign-out
  keeps the profile, its directory and its `account.json`. No command removes a profile; to
  remove one, stop the agent and remove its directory.
  From #240 this holds for `default` as for any name. The one agent of `v0.4.0` always reads
  `default`, so a `session.json` with no `account.json` there is "unreadable" (section 5) to
  every request. The supervisor looks at no other file: such a `default` is no profile, `status`
  and `account` answer logged out and `unlock` and `sign-out` `not_logged_in`. Only a sign-in
  reports it, and `tyr auth logout` does not remove the left `session.json`: a person deletes it.
  A `vault.json` left alone there is not read either, and a sign-in replaces it.
- **At most 8 profiles exist in one agent**, `default` included when it exists. The limit is
  checked by a sign-in that would create one (section 6.5).
  From #240 the supervisor keeps the profile table and the limit, starts a worker for each profile
  that exists (it looks at names and at the existence of `account.json`, and reads no state file)
  and reserves a place for a new name before its worker starts (section 6.5). `profiles` and the
  directory of a profile are still created by the sign-in commit, in the worker.
- **What the agent finds in `profiles`** when it starts (section 8.1): a directory whose name is
  a valid profile name is a profile directory. An entry of any other name, or named `default`,
  and an entry that is not a directory, is not a profile (from #240 `default` is one): it is
  never opened and never removed.
  When more than 8 profiles exist on disk, which only a person who copied directories can cause,
  the agent loads `default` and then the others in the order of their names until it holds 8,
  and logs one `warn` line with the number left out, not their names. A profile left out does
  not exist for that agent.
- **A valid profile name is PUBLIC** (`threat-model.md` section 7): it may appear in errors,
  warnings and logs. The paths it is part of stay PRIVATE.
- **One `lock` file** covers the whole state directory, the profiles included (section 6.1).
  There is none in a profile's directory.

**From `v0.5.0` `default` is `profiles/default/`**, as every other profile is (#237, which
replaces M7 of #66). The supervisor moves the three files at start (section 8.1). The name
`default` under `profiles` is then a profile. Every worker has a directory that contains no
other profile, and its backend has no port that lists profiles or opens another name: it builds
one directory, `profiles/<its name>/`. This is confinement of correct code, not a boundary:
code running in a worker can open any file of the user (`agent-per-account.md` section 3).

```text
$XDG_STATE_HOME/tyr/            0700   the state directory
  lock                                 held by the supervisor
  profiles/                     0700
    default/                    0700   the profile default
      account.json session.json vault.json
    work/                       0700   the profile work
      account.json session.json vault.json
```

## 3. The files

Every profile has the three files below, in its directory (section 2.1); `lock` exists once, in the
state directory. Every file has mode `0600`. Each but `lock` is a JSON object with a `"version"`
(`1`, except `vault.json`: `3`). Unknown fields are ignored; any other version is "unreadable"
(`vault.json` versions 1 and 2 are the exception, below). The set of fields is closed by
`TM-DISK-3`.

| File | Content | Lifetime |
| :-- | :-- | :-- |
| `account.json` | `server` (string), `email` (string), `device_id` (lower-case UUID), `ca_file` (absolute path or `null`) | Kept across logout |
| `session.json` | `refresh_token` (string), `kdf` (`{"kind": "pbkdf2", "iterations": N}` or `{"kind": "argon2id", "iterations": N, "memory_mib": N, "parallelism": N}`), `protected_key` (the protected user key, a type 2 cipherstring) | Deleted by logout |
| `vault.json` | The vault cache, below | Replaced by each sync, deleted by logout |
| `lock` | Nothing: an empty file whose `flock` says which agent owns the directory (section 6), mode `0600` | Created at agent start, never deleted, kept across logout |

`session.json` is "the refresh token file" of `TM-MEM-4`. The KDF and the protected key are stored
because a refresh never re-delivers them and `tyr vault unlock` must work offline: the agent uses
the email, `kdf` and `protected_key` of the session it holds. `tyr vault status` reports
`synced_at`, and `tyr item list`, `tyr item get`, `tyr item totp` and `tyr folder list` are served
from the whole cache; in both cases from the agent's copy in memory, which is what the file holds
(section 4). A password is never a field of any of these files.

The access token has no place in any file, and no function of `tyr-store` accepts one
(`TM-DISK-4`).

### `vault.json`, the cache

Written by every sync (`tyr vault sync`, the background sync, the first sync of a sign-in) and by
the write commands (section 7). It is `tyr`'s own document around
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
the agent while it answers a read (`ipc-contract.md` sections 6.12 to 6.15), and nothing opened is
stored.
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

Who writes each field, and when. The writer is always the agent; the second column is the
request it serves, or its own background work:

| Field | Written while serving | When |
| :-- | :-- | :-- |
| `server`, `email` | the sign-in (`tyr auth login`) | At a successful sign-in, from the request (the flags, else the prompt for the email), else the stored values |
| `device_id` | the sign-in | At the first successful sign-in of the profile: 16 random bytes from the OS, formatted as a version 4 UUID (`TM-ASSET-2`). Every later sign-in of that profile reuses it, so the server sees one device per profile |
| `ca_file` | the sign-in | At a successful sign-in: the absolute path of `--ca-file`. When the command names a server, exactly what it says (none if absent); otherwise the flag if given, else the stored one |
| `refresh_token`, `kdf`, `protected_key` | the sign-in | At the commit of a successful sign-in (section 6). A token refresh, for any request or for the background work, replaces the token and keeps the other two |
| the whole of `vault.json` (`user_id` included) | a sync: `tyr vault sync`, the background sync, the first sync of a sign-in, the follow-up sync of a write | After a successful fetch whose `profile.key` matches the session's protected key, at the commit of that sync |
| one cipher entry, or one folder entry, of `vault.json` | a write command | After a successful write whose answer is the full object (section 7), inside the write's turn in the queue; `synced_at` and `user_id` are untouched |

A sign-in gives the key to the key slot, then writes `account.json`, then `session.json`, in one
commit (section 6.5): a sign-in that fails before its commit leaves both files as they were. If
`session.json` cannot be written after `account.json` was, the key is dropped again, the account
is the new one and there is no session.

**Logged in**, for a profile, means its `session.json` exists. A `session.json` without an
`account.json` is "unreadable".

## 4. Reading, writing, deleting

**The copy in memory.** The agent reads the three files of every profile once, when it starts
(section 8), and from then on holds the account, the session and the parsed cache of each in
memory (`state-store.md`
section 1, `TM-DISK-1`). Memory is the authority while the agent runs: a request is served from
it and no file is read again, except by the reload of section 8. The copy holds what the files
hold and nothing derived from them: the read view is still computed per request, and nothing
decrypted is kept (`TM-MEM-15`).

- **Read** (`TM-DISK-7`): check the directory rule on the state directory and, for a named
  profile, on `profiles` and on the profile's directory, each opened without following a
  symbolic link and reached through the one above it; open the file without following a symbolic
  link, then check on the open file: a regular file, owned by the user, with no group or other
  permission bit. Anything else is "unsafe". At most 64 KiB is read (`vault.json`: 64 MiB, with
  the buffer sized from the file size). The `lock` file is opened and checked the same way and is
  never read. A missing directory or file is "absent", not an error.
- **Write** (`TM-DISK-6`), always under the commit lock (section 6): create `.<name>.tmp.<pid>`
  in the same directory with `create_new` and mode `0600` (so `TM-DISK-5` holds from creation),
  write, `fsync`, rename over the target, then `fsync` the directory (best effort). **The file
  first, then memory**: the copy in memory is replaced only after the rename succeeded. On
  failure the temporary file is removed, the old file is untouched and memory is unchanged, so
  the two never disagree. The directory rule is checked at every write, as before.
- **A read request never waits for a write.** It takes the copy that is current when it starts
  and sees the old cache or the new one, never a mix. It takes neither the queue nor the commit
  lock for longer than it needs to pick that copy up.
- **Delete**: `unlink` of `session.json` and of any leftover `.session.json.tmp.*`; the cache is
  deleted the same way (`vault.json` and `.vault.json.tmp.*`). A missing file is fine. `unlink` is
  not a secure erase (`TM-MEM-4`). `lock` itself is never deleted. The order of a sign-out is in
  section 6.

**The size limit under a long life.** The 64 MiB limit binds the read at start and every write.
A sync whose snapshot would be over it fails and keeps the previous cache, on disk and in memory;
a write command's patch that would exceed it is a failed cache update (section 7). The agent
therefore never holds more than one cache of at most 64 MiB per profile between requests, plus,
while a sync or a patch of that profile is written, the snapshot being built and its encoded
bytes (in a zeroizing buffer, as before). There is no growth with the days the agent runs: each
sync replaces the copy. **The limit of 8 profiles is what bounds the whole**: 8 caches, 512 MiB
of file content at the very most, where `state-store.md` measured 15.5 MB for 10,000 items.

**Temporary files.** One agent has one process id, so it has at most one temporary file per state
file of a profile, and it replaces its own leftover of the same name before it writes. An agent
killed between the creation and the rename leaves one `0600` temporary file: a whole or partial
copy of the session (with the token) or of the cache. Nothing is ever read from one. They are
removed:

- **when an agent starts**, after it took the lock and before it reads anything: in the state
  directory and in the directory of every profile it loads, every entry named
  `.account.json.tmp.*`, `.session.json.tmp.*` or `.vault.json.tmp.*` is unlinked, whatever process
  id it carries (the lock says no other process is writing one). This also removes what a killed
  `v0.3.0` `tyr` left. A failure to remove one is logged at `warn`, without the path (`TM-LEAK-2`),
  and does not stop the start;
- **at sign-out** of the profile, with the file they shadow (the delete rule above).

Nothing else sweeps them: a directory that no agent opens again keeps its leftover until a
sign-out by an older `tyr` or until the person removes it.
From #240 there is one process id per worker, so the same holds per profile: a worker removes the
leftovers of its own directory when it starts, and the supervisor, which holds the lock, removes
those of the old place of `default` when it migrates (section 8.1).

## 5. Errors

| State | Meaning | Result of a request |
| :-- | :-- | :-- |
| Absent | no directory or no file | not an error: no account, or logged out |
| Unsafe | a directory (the state directory, `profiles`, the profile's own) or a file fails the rules of section 2 or 4 | `state_unsafe`, exit 22 |
| Unreadable | corrupt JSON, another `version`, a session without an account (from #240 reported by a sign-in only, section 2.1), a file over its limit (64 KiB; `vault.json`: 64 MiB), no usable directory, a file or a directory that cannot be read or created | `state_unreadable`, exit 22 |

The queue gives one more result, `state_busy` (section 6), which is not a state of a file.

A state is the state of one profile: an unsafe or unreadable file of one never fails a request
for another, and a defect of the state directory itself is a defect of every profile. The agent
finds these when it starts, when it reloads and when it writes; section 8 says what it does in
each case and which requests then fail. `tyr vault lock` never depends on the state. An
absent `vault.json` with a logged-in account, and a `vault.json` of version 1 or 2, is
`not_synced`, exit 14, for the commands that read the cache, not "not an error": they have
nothing to list.

The errors carry no path and no file content (`TM-LEAK-1`, `TM-LEAK-2`). The codes, the exit
classes and the messages are `cli-surface.md` section 8's.

## 6. The state lock

`TM-DISK-11`. Until `v0.3.0` one advisory lock, taken by each command, serialised everything that
changes what the state directory says about the account. From `v0.4.0` one process owns the
directory, a background sync that nobody started can be in flight at any time for each of up to
8 profiles, and `TM-MEM-14` forbids that lock, the idle timer or exit wait for the network or the
disk. The one lock becomes the mechanisms below, each with one job. They are defined here once;
`ipc-contract.md` section 8.3 says what a peer observes of them and `cli-surface.md` what a
command does.

From #240 the mechanisms are split between processes: the `lock` file and the profile table are the
supervisor's; the queue, the commit lock, the epoch and the stamp of a profile live in its worker,
unchanged; the turn at the KDF becomes a `flock` on the file `kdf` of the supervisor's private
directory (`ipc-contract.md` sections 8.2 and 11.2). In the table below "one per agent" then means
one per supervisor, or for the turn at the KDF one across the workers of a supervisor, and no lock
of one process is ever taken by another.

| Mechanism | How many | What it is | What it serialises | Held across the network |
| :-- | :-- | :-- | :-- | :-- |
| The `lock` file | one per state directory | an exclusive `flock(2)`, taken once when the agent starts and held until it exits | one agent per state directory; an older `tyr` beside it | for the agent's whole life; nothing waits on it inside the agent |
| The profile table | one per agent | a short lock in memory | which profiles exist, and the limit of 8 | never |
| The turn at the KDF | one per agent | one key derivation at a time | the derivations of every unlock and sign-in | never; it is held for a derivation only |
| The queue | one per profile | one turn at a time, first come first served | the syncs and writes of the profile | yes: a turn lasts for all the requests of its operation |
| The commit lock | one per profile | a short lock in memory | every change of the profile's account, session, tokens and cache, in memory and on disk, and every change of its epoch | never |
| The account epoch | one per profile | a counter in memory | nothing: it lets an operation find out that the account it started with is gone | not a lock |

**Profiles never wait for each other**, except for the turn at the KDF: a sync, a write, a
commit or a sign-out of one profile takes nothing that another profile's work can hold (M4
of #66). A server that never answers one profile delays no other.

**None of them is taken by `tyr vault lock`, by the idle timer or by agent exit** (`TM-MEM-14`).
Those three take the mutex of a key slot and nothing else, and that mutex is never held across a
network or a disk call, nor across a key derivation (`crate-layout.md` section 4). A server that
never answers can delay a sync or a write, never a lock. `tyr vault lock --all` (M9) takes the
mutex of each key slot in turn, one at a time, and drops every key; it reads no state and looks
at no profile's files, so it works whatever state any profile is in.
From #240 it is instead a `lock` sent to every worker at once, and a worker that has not answered
within 1 second is killed (`ipc-contract.md` section 6.10): the supervisor never waits on one
worker to reach another, and a lock of one profile has the same bound.

### 6.1 The `lock` file

- **The file.** `lock` in the state directory, mode `0600`, created when the agent starts (the
  directory is created `0700` then, section 2). It is opened without following a symbolic link
  and checked as section 4 checks a file. The file is never deleted, is kept across logout, and
  its content is empty and means nothing. **It is the only one**: it covers `default` and every
  directory under `profiles`.
- **Taken once, without waiting.** The agent tries the exclusive `flock` one time when it starts
  (section 8) and keeps the open file until it exits. It never takes it again and no operation
  inside the agent waits on it.
- **Held by another process: the agent refuses to start.** That is a second `tyr-agent` on the
  same state directory (started through another `TYR_AGENT_SOCK`), or an older `tyr` command that
  holds the lock at that moment. The agent prints one line, opens no state file, serves nothing
  and exits 1 (`cli-surface.md` section 4 has the message). In the second case starting it again
  works.
- **Two agents** are two sockets and two state directories (`XDG_STATE_HOME`), as before, and
  have nothing to do with profiles. Two agents on one directory are never both running.
- **A lock left by a killed agent means nothing.** The kernel released it when the process died;
  the file that remains is the same empty file, and the next agent takes it.
- **From #240 the supervisor takes it**, once, and holds it for its life; a worker takes none.
  Every "the agent" of this section is then the supervisor, and `TM-DISK-11`'s "one agent per
  state directory" reads "one supervisor per state directory".
- **An older `tyr`** (`v0.3.0`) that takes the lock beside a running agent waits its own 45
  seconds and fails with its `state_busy`, having changed nothing (section 9).

### 6.2 The account epoch and the account stamp

- **The epoch** is a counter the agent keeps in memory for each profile. Every commit of a
  sign-in and every sign-out of the profile adds one to it, under the profile's commit lock; so
  does entering the error mode of section 8. Nothing else changes it. It is read without the
  commit lock.
- **Every operation remembers the epoch it started under**: a sync, a write, a token refresh, an
  unlock, the notification connection. Before each request it sends to the server, and at its
  commit under the commit lock, it compares. If the epoch moved, the operation is **stale**: it
  sends nothing more, writes nothing, hands over nothing and ends. A request that was already on
  its way to the server may still complete there (`TM-MEM-14`); its answer is not written.
- **The stamp** is what the CLI holds of the epoch, because the CLI reads no account
  (`ipc-contract.md` section 6.4, the field `stamp`). **What it is made of**: 16 bytes from the
  OS random source, drawn anew each time the agent loads a profile that has a session and each
  time the epoch of a profile changes into one with a session, written as base64 with the
  URL-safe alphabet and no padding (22 characters). A profile with no session, or in the error
  mode, has no stamp (`null`). So two requests carry the same stamp only when the same agent
  process answered both for the same profile under the same epoch, and a stamp of one profile is
  never the current one of another.
- The stamp is not a secret, is derived from nothing of the account, lives in memory only and is
  never written to the state directory (`TM-DISK-3` is unchanged).
- **Who carries it** (`ipc-contract.md` sections 6.9, 6.17 and 6.23). The answers that tell a
  command the state of the profile carry the stamp: `status`, `account`, a sign-in, the check of
  a write, and every `locked` error. Every request that follows a prompt for an existing session
  sends it back: an unlock (`tyr vault unlock`, and the unlock a read or a write command does on
  a locked vault) and every write. The agent compares it with the current stamp of the profile
  the request names when the request arrives and, for a write, again when its turn in the queue
  comes. A stamp that is not the current one, **or that is missing**, is refused with
  `not_logged_in`, detail `account_changed`; nothing was handed over and nothing was sent.
- **A restart of the agent changes every stamp.** A prompt that was open across a restart ends
  the same way, once. That is the safe direction, and the new agent is locked anyway.
- A sign-in sends no stamp: there is no session to compare with, and its own check is that none
  exists (6.5).

### 6.3 The commit lock and the profile table

**The commit lock** is one short lock in memory per profile. Under it, and only under it, the
agent changes the account, the session, the tokens or the cache of that profile, in memory or on
disk, and changes its epoch.

- It is **never held across a request to the server, a key derivation or a wait** for the queue.
  What it spans is a comparison of the epoch and at most the write or the removal of the state
  files of one commit (section 4): milliseconds, and about 75 ms for a cache of 10,000 items
  (`state-store.md`).
- Whoever takes it **compares the epoch first** and does nothing if it is stale (6.2).
- A sign-in, a sign-out and an unlock take it without a turn in the queue, so none of them waits
  behind a sync or a write that is waiting for the server.

**The profile table** is the agent's list of the profiles that exist (section 2.1), with one
short lock for the whole agent. A request finds its profile in it; a profile that is not in it
is answered as a profile with no session (`ipc-contract.md` section 6.1). The table changes at
one way only, by a sign-in that creates a profile (6.5). Its lock is held for a lookup or for
one change of an entry, in memory only: never across a disk or a network call.

**The fixed order**, wherever more than one is held: the queue of a profile, then its token
refresh (6.6), then its commit lock, then the profile table, then the mutex of its key slot.
Never the other way round, and never two profiles' locks at once. The turn at the KDF is waited
for and held with none of these held. Lock, the idle timer and exit take the mutex of a key slot
only.

**From #240 the profile table is the supervisor's.** It holds which profiles exist, their workers
and the reservations of section 6.5. It takes no part in a worker's order above: a worker has one
profile and one key slot.

### 6.4 The queue

The syncs and writes of one profile run one at a time, across their requests to the server, in
the order they asked. A turn belongs to one operation:

| Operation | Its turn lasts |
| :-- | :-- |
| a sync (`tyr vault sync`, a background sync from the timer or from a notification, the first sync of a sign-in) | from before it reads the session and the cache until its commit ended |
| a write (the request without `check`, `ipc-contract.md` section 6.17) | from its second comparison of the stamp until its cache update ended, a follow-up sync included: that sync runs inside the write's turn and never asks for one |

- **Why a queue and not the epoch alone.** A sync that could run beside a write would fetch a
  vault from before the write and replace the entry the write just stored. In turns, what a
  write decided on is the cache it then patches, and section 7 needs no revision check.
- **The wait bound.** 45 seconds, counted by the agent from the arrival of the request (a
  request to the server times out at 30). A command's sync or write that has not got its turn by
  then is answered `state_busy`, exit `18`, class "State busy" (`cli-surface.md` section 8: `the
  agent is busy with another sync or change of this vault`). It changed nothing, sent nothing
  and can be run again unchanged. That is still the only failure that is safe to run again as it
  is and is neither a server, a usage nor an internal fault, which is the reason for its own
  exit number.
- **Only a sync or a write can get `state_busy`.** A sign-in, a sign-out, an unlock, a lock, the
  check of a write and the reads never wait for a turn and never answer it.
- **A sync joins a sync** (`ipc-contract.md` section 8.3). A `sync` request that arrives while a
  sync of its profile has the turn gets that run's result, and the first sync that starts for a
  group of waiting `sync` requests serves all of them. A sync that waits behind a write, a write
  that waits behind a sync, and a write behind a write take the next turn.
- **A background sync** uses the same queue. A tick that finds a sync of its profile running or
  waiting is dropped: that sync is the sync. One that cannot start within the bound behind a
  write did not run: nothing was sent, nothing changed, it is not a failure, and the timing
  policy (`tyr-vault`) schedules the next one (`cli-surface.md` section 9.3).
- **A stale operation leaves the queue early**: it compares the epoch before each request, so
  after a sign-out it holds its turn for one request at most (30 seconds), less than the bound.
- A request still waiting for its turn when its connection closes is removed without starting
  (`ipc-contract.md` section 8.2).
- **Tests only.** The environment variable `TYR_STATE_LOCK_WAIT_MS`, read by `tyr-agent` when it
  starts, shortens the wait bound of every queue (milliseconds, at most 45000; any other value
  is ignored). It is not in `--help` and is not a user setting.

### 6.5 Sign-in, sign-out, unlock

**Sign-in** (`ipc-contract.md` section 6.7). The agent refuses a sign-in while the profile has a
session (`already_logged_in`), and one that would create a ninth profile (`usage`, detail
`too_many_profiles`). Otherwise, with no lock held, it signs in to the server and, in its turn
at the KDF, derives the key from the password and the protected key it received. Then one
commit:

1. the commit lock of the profile. For a name that is new, the sign-in put a **pending** entry
   into the profile table when it arrived, so that two sign-ins of one new name share one commit
   lock; a pending entry does not exist for any other request and is not counted;
2. a session exists now (another sign-in of this profile committed first): `already_logged_in`,
   nothing is written, the key and the tokens of this attempt are zeroized;
3. a profile that does not exist yet: under the lock of the profile table, 8 profiles exist
   already and the answer is `too_many_profiles`, with nothing written; otherwise its entry
   stops being pending. Two sign-ins that would create the eighth and the ninth cannot both pass.
   `profiles` and the profile's directory are then created, `0700`, if they are absent;
4. the epoch moves, and a new stamp is drawn;
5. any cache left from before, and its leftovers, are deleted, so one account's cache is never
   under another's session;
6. the key goes into the key slot of the profile, under the new epoch;
7. `account.json` is written, then `session.json`, then memory is set: the account, the session,
   both tokens, no cache;
8. the commit lock is released.

A failure at steps 3, 5 or 7 ends the sign-in with the state error: the key is dropped, the
tokens are zeroized, the epoch moves once more, and a profile that step 3 admitted and whose
`account.json` was not written is pending again (its empty directory stays). A pending entry is
dropped when no sign-in is using it. The sign-in is
all or nothing up to the session.

The first sync then asks for a turn like any sync. A sign-in whose first sync fails, or meets the
bound, is still signed in.

**From #240 the pending entry and the check of step 3 become a reservation in the supervisor.** A
`sign-in` under a new name reserves a place when it arrives, before a worker is started; a second
sign-in of the name shares it and the worker, whose commit answers `already_logged_in` to the
loser (steps 1 and 2). With 8 existing or reserved, a further new name is refused at once with
`too_many_profiles`. When the sign-in ends and no `account.json` exists, the reservation is
dropped and the worker stopped. So when two new names race for the last place the later arrival is
refused even if the earlier one then fails. `profiles` and the directory are created at the
commit, in the worker.

**Sign-out** (`ipc-contract.md` section 6.8). It needs no turn in the queue and never waits for
the server.

1. The key of the profile is dropped, at once and before anything else (the mutex of its key
   slot only).
2. The commit lock of the profile.
3. The epoch moves, and the profile has no stamp. That is what stops the background work: every
   sync, write and refresh of the profile in flight is stale from here (6.2), the timer of its
   background sync is cancelled, and its notification connection is told to close. None of them
   is waited for.
4. The key is dropped again. This is the one that counts: an unlock that was deriving a key
   cannot put it in the slot after the epoch moved (below).
5. Both tokens are zeroized and the copy of the cache in memory is dropped.
6. The cache is deleted (`vault.json` and its leftovers).
7. The session is deleted last (`session.json` and its leftovers). Memory then says: the account,
   no session.
8. The commit lock is released.

The profile's `account.json` and its directory stay, and so does `lock` (`TM-MEM-4`). **A
sign-out that stopped halfway**, because a delete failed or the agent was killed between steps 6
and 7, leaves a disk that still says logged in, with or without a cache, and no key anywhere.
The agent that failed a delete answers the sign-out with the error of `ipc-contract.md` section
6.8 and loads the state of the profile again as when it starts (section 8): logged in, locked,
the background work started again. An agent that was killed does the same when it is started.
In both cases the sign-out can be run again.

**Sign-out of every profile** (`"all": true`, M10). The key of every profile is dropped first, as
`tyr vault lock --all` does. Then each profile that has a session is signed out by steps 2 to 8,
one after the other in the order of the names, each under its own commit lock only. A profile in
the error mode tries to leave it first. A failure in one does not stop the others: all are tried,
and the request then answers that failure, a state error before any other. A defect above the
profiles is answered the same way.

**From #240 the supervisor runs it, and the profiles are signed out at the same time**, not one
after the other. It drops every key first (`ipc-contract.md` section 6.10), sends the sign-out to
every worker at once, starting again first a worker that was killed, since its files must be
deleted, and gathers the answers; a worker that has not answered within 25 seconds, and one refused
for its build, count as `internal`. Every profile is tried. `signed_out` counts those that had a
session and were signed out; when any failed the request answers one failure, a state error before
any other and among equals that of the first profile in the order of the names; `not_logged_in` is
the answer only when every worker answered and none had a session (`ipc-contract.md` section 6.8).

**Unlock** (`ipc-contract.md` section 6.9). The agent, not the CLI, reads the KDF parameters and
the protected key: they are those of the profile's session in memory.

1. The stamp of the request is compared (6.2); the agent notes the epoch and takes the KDF
   parameters and the protected key of the session.
2. With no lock held, it waits for its turn at the KDF and derives the key. This is the slow
   part. **One derivation runs at a time in the whole agent** (M4): an unlock or a sign-in of
   any profile waits here behind another's, and nowhere else.
   From #240 the turn is the exclusive `flock` of `ipc-contract.md` section 8.2, taken on a
   blocking thread.
3. Under the mutex of the profile's key slot it compares the epoch again and puts the key in
   only if it has not moved; otherwise the key is zeroized and the answer is `not_logged_in`,
   as for a stale stamp.

A sign-out moves the epoch before its second lock (steps 3 and 4 above), so whichever of the two
comes first, no key of a signed-out account stays in the slot. An unlock takes no turn in the
queue: after the password was typed it never waits behind a write or a sync. A lock never waits
for the turn at the KDF either: a derivation in flight is not interrupted, and its key goes into
the slot when it ends, as for any unlock that was asked before the lock.

### 6.6 The token refresh

One refresh at a time per profile, for whoever needs a fresh access token: a sync, a write, the
notification connection. The others wait for the one in flight and use its result. Its request
runs with no commit lock held; its commit, under the commit lock and only if the epoch has not
moved, writes `session.json` with the new refresh token and then replaces both tokens in memory.
A refresh whose answer arrives after a sign-out writes nothing. A refresh whose file cannot be
written has failed, as in `v0.3.0`: memory keeps the previous tokens (section 4), and if the
server no longer accepts the previous refresh token the session ends as a rejected refresh token
does. A rejected refresh token changes no file and moves no epoch: the session stays on disk,
the background work of the profile stops until the next sign-in, and the reads keep serving the
cache (`cli-surface.md` section 9.5).

### 6.7 The rules the lock gave, restated

`TM-DISK-11` names three outcomes. Each is kept, per profile, by these steps:

| Rule | How it holds now |
| :-- | :-- |
| A sign-out cannot be undone by a write or a sync in flight | The sign-out moves the epoch under the commit lock before it deletes anything. Every commit (a sync's cache, a write's patch, a refresh's token) is made under the commit lock after comparing the epoch, so one that started before the sign-out writes nothing after it. One that was already writing finishes first, and the sign-out then deletes what it wrote |
| Two sign-ins cannot overwrite each other | The second to reach its commit finds the session under the commit lock and answers `already_logged_in`; it wrote nothing and its key reached no slot |
| An unlock, or a write, whose prompt spanned a sign-out and a sign-in to another account hands over nothing and sends nothing | The request carries the stamp of before the prompt (6.2). After a sign-out and a sign-in the epoch moved twice, the stamp is not the current one, and the agent answers `not_logged_in` before it derives a key or sends a request. What it compares is the stamp, not the email, the KDF and the protected key that the CLI of `v0.3.0` compared: the agent holds those itself, and they cannot differ from its own session |

And the cases that are new. What the interrupted command is told is `ipc-contract.md` section
8.3:

| Case | What happens |
| :-- | :-- |
| A background sync is waiting for the server when the person signs out | The sign-out does not wait. The sync's answer arrives under another epoch and is dropped; no cache is created after the logout |
| A background sync is waiting for the server when the person signs out and signs in to another account | The same: the epoch moved twice, the old answer is dropped, and the first sync of the new account takes the next turn, at most one request timeout later |
| A commanded sync, or a write not yet sent, when the sign-out lands | Stale: nothing more is sent, and the command is answered `not_logged_in` |
| A write was already sent when the sign-out lands | The server may apply it. Its answer is not stored: there is no cache. The command is answered `outcome_unknown`, detail `signed_out` |
| The vault is locked while a write or a read is running | The key is gone at once. The use case asks for the key at each use and its next key operation fails as locked. A request already sent may complete, and its cache update, which needs no key, is made |
| A notification arrives for a profile that was signed out | The connection was told to close at the sign-out; whatever it still delivers carries an older epoch and schedules nothing |
| A second agent is started on the same directory | It cannot take the `lock` file and refuses to start (6.1) |
| A sync is due while a write of the same profile has its turn, or the reverse | The later one waits for its turn (6.4) |
| One profile's server hangs during a sync | Only that profile's queue waits. Every other profile syncs, writes, signs in and out as if it were alone |
| A request names one profile and carries the stamp of another | The stamp is not the current one of the profile named: `not_logged_in`, nothing handed over, nothing sent |
| The same account is signed in under two profiles | Two sessions, two device identifiers, two caches, two keys. A write through one reaches the other's cache by that profile's own sync, as a write from another device would |
| Two sign-ins create two new profiles when 7 exist | The profile table admits one; the other is `too_many_profiles` and wrote nothing (6.5) |

## 7. The cache after a write

Decided in #132 (D3); from `v0.4.0` the write is made by the agent (D3 of #44,
`ipc-contract.md` section 6.17). A write never rewrites a cached object locally: what enters the
cache is bytes the server sent, so `TM-DISK-1` holds, in memory as on disk. Everything below
happens inside the one turn in the profile's queue that the write took (section 6.4), after the
request was answered, and each change of the cache is one commit (section 6.3): the file first,
then memory.

| Write | Answer (`bitwarden-contracts.md` 21.7) | Cache |
| :-- | :-- | :-- |
| `item create`, `item edit`, `item restore` | the full cipher object | the answer's bytes replace the entry of that `id` in `ciphers`, or are added after the last one |
| `folder create`, `folder rename` | the folder object (`id`, `name`, `revisionDate`) | the folder entry of that `id` is replaced or added, as `tyr` parses it |
| `item delete --permanent` | empty | the entry of that `id` is removed |
| `item delete` (the trash), `folder delete` | empty | an ordinary sync inside the write's turn (it never asks for a turn of its own) |
| any `2xx` of another shape | not what the write expects | an ordinary sync inside the write's turn |

- **The check decides nothing.** The check request that precedes every write (`ipc-contract.md`
  section 6.17) takes no turn and changes nothing; the agent keeps nothing of it but gave the
  CLI the stamp.
- **The cache a write decides on is the cache it patches.** When its turn comes the write
  compares its stamp again (section 6.2), then resolves its selector and the refusals of the item
  rules against the copy in memory. No sync and no other write of the profile can change that
  copy until the turn ends.
- **A background sync cannot land between a write's request and its cache update.** It needs a
  turn, and the write has it. A sync that became due meanwhile, from the timer or from a
  notification (the server announces the write itself), waits and runs after the write, on top
  of the patched cache. A sync that had its turn before the write finished before the write read
  the cache. So a patch is never replaced by an older `/sync` body.
- **A replaced or added entry** is a byte slice cut from the answer exactly as a sync cuts one from
  `/sync`, so the file stays what a sync would have written (the answers and `/sync` come from the
  same function of the server, 21.7). The file is written atomically as always (section 4) and
  must stay within the size limit; a write that would exceed it keeps the previous file and the
  previous copy in memory and is handled as a failed cache update below.
- **Nothing else moves.** `synced_at` and `user_id` are not changed by a patch; a follow-up sync
  moves `synced_at` like any sync. The read view is derived from the new bytes by the next read.
- **A rejected write** (`write_rejected`, exit 20) applied nothing: the cache is left as it was,
  then the one ordinary sync of the command replaces it, inside the same turn.
- **An unknown outcome** (`outcome_unknown`, exit 21) changes nothing and syncs nothing within
  the turn. The agent skips the notification of its own writes, so it asks for one debounced sync
  in its place (`cli-surface.md` section 9.4); with the channel switched off the next background
  sync shows what the server did.
- **A write the server accepted** whose cache update or follow-up sync failed is a success: the
  answer says the cache is `stale` and the CLI prints the warning of `cli-surface.md` section 8.
  The cache may then lag the server until the next sync, as it can at any time; with the channel
  on, one debounced sync is asked for, as for an unknown outcome.
- **After a sign-out** nothing is written. A write that arrives after it carries a stale stamp
  and sends nothing; one that was already sent has a stale epoch at its commit and stores nothing
  (section 6.7).
- **After a lock** the write's next key operation fails as locked. If the request was already
  sent, the cache update is still made: it needs no key.

## 8. The agent and the state directory

### 8.1 At start

This is the one agent. From #240 the steps are split, and the supervisor's come first:

1. resolves the directory and creates its last level `0700` if it is absent;
2. opens `lock` and takes the `flock` once, as below;
3. **migrates `default`** (below);
4. finds the profiles: the directories of `profiles` whose name is a valid profile name,
   `default` included, that hold an `account.json`, at most 8;
5. starts one worker for each.

Each worker then removes the leftovers of its directory, reads its three files and starts locked
(steps 4 to 6 below, for one profile). It takes no `lock`.

**The migration.** Each of `account.json`, `session.json` and `vault.json` found in the state
directory itself is renamed into `profiles/default/`, which is created with `profiles`, `0700`,
`account.json` last, so that a start that was killed halfway finishes at the next one. Leftover
temporary files in the old place are removed. No file content is read. **Nothing is moved when
`profiles/default/account.json` exists or a file is in both places**: an older `tyr` or agent ran
after the upgrade and signed in again, and moving the rest would put the session of one account
beside the account of another. Nothing is deleted, `profiles/default/` wins, the old files stay
untouched, and the supervisor logs one `warn` line at every start until a person removes them. A
failure of the migration puts `default` in the error mode and is retried as any state error is
(section 8.2).

The one agent's sequence:

Before it serves a request, and after it read `config.toml` (`cli-surface.md` section 4),
`tyr-agent`:

1. resolves the directory (section 2); creates its last level `0700` if it is absent;
2. opens `lock`, creating it `0600` if it is absent, and tries the `flock` once. Held by another
   process: the agent refuses to start (section 6.1);
3. finds the profiles: `default`, and the profile directories of `profiles` (section 2.1), at
   most 8 in all;
4. removes the leftover temporary files of each (section 4);
5. reads the `account.json`, `session.json` and `vault.json` of each into memory, under the rules
   of section 4. A profile whose `account.json` is absent does not exist and holds nothing;
6. starts with **every profile locked**: no key is on disk.

What each profile then is, on its own:

| Found | The profile is | Background work |
| :-- | :-- | :-- |
| no account | not existing (`default`: logged out, with no account) | none |
| an account and no session | logged out | none |
| an account, a session and a cache of version 3 | logged in, locked, serving the cache | starts at once: the background sync and the notification connection (D5 of #44), with a token refresh first, since no access token is on disk |
| an account, a session, and no cache or one of version 1 or 2 | logged in, locked, `not_synced` for the commands that read the cache | starts at once; its first sync writes the cache |
| a state error | see 8.2 | see 8.2 |

A locked profile that has a session uses the network. "Locked" means no key, not no traffic
(`threat-model.md` section 3).

### 8.2 A state error

An unsafe or unreadable state never stops the agent from starting: the person needs it running
to be told what is wrong. The agent reports the error and what it refuses depends on where the
error is. **The error is that of one profile**; the others are not touched by it.

| What is wrong | Requests for the profile | Its background work | The agent writes or deletes |
| :-- | :-- | :-- | :-- |
| **Unsafe**: a state file of the profile, or its directory, fails the rules of section 2 or 4 | every request that needs the state fails with `state_unsafe` | none | nothing in that profile: a directory someone else may control is not written to, and a sign-out is refused like any other request |
| **Unreadable account or session**, or a directory or file of the profile that cannot be read or created | every request that needs the state fails with `state_unreadable` | none | nothing in that profile |
| **Unreadable cache only**: the account and the session are read, nothing is unsafe, and `vault.json` is corrupt, of an unknown version or over its limit | the requests that read the cache fail with `state_unreadable`; the others work | runs | the next sync, a background one or `tyr vault sync`, replaces the file without reading it, as `v0.3.0` did. The cache heals on its own |

The first two rows are **the error mode** of a profile. A request "needs the state" when it
reads or changes the account, the session or the cache: a sign-in, a sign-out, `account`,
`status`, an unlock, a sync, every read and every write, check included. `lock` never does.
`profiles` (`tyr auth list`) never fails for the error of one profile: it lists the profile with
its error (`ipc-contract.md` section 6.6). A defect above the profiles is its answer.

**A defect above the profiles.** The state directory, `profiles` and the `lock` file are shared:

- the state directory or the `lock` file is unsafe, cannot be used, or there is no usable
  directory: every profile is in the error mode, with that error. The agent knows of no named
  profile then, and a request that names one gets the same error;
- `profiles` is unsafe or cannot be read: every named profile is in the error mode, with that
  error; `default`, whose files are not under it, works.

The rest holds per profile:

- **Leaving the error mode needs no restart.** While a profile is in it, and only then, the
  agent runs the steps of 8.1 again for that profile at each request that needs its state
  (taking the `lock` file if it does not hold it yet, and finding the profiles again when the
  defect was above them). When that succeeds the profile is what the table of 8.1 says, its
  background work starts, and the request goes on. So a person who fixed a mode bit, or removed
  a directory as the message says, runs the command again and it works. There is no timer:
  nothing retries while nobody asks.
- **In the normal mode the agent never reads the files again.** Memory is the authority
  (section 4). A profile directory that appears under `profiles` while the agent runs is not
  seen before the next start; only a sign-in adds a profile to a running agent.
- If the reload finds the `lock` file held by another process, every profile stays in the error
  mode with `state_unreadable` and the agent logs one `warn` line: another process owns the
  directory now.
- **Entering the error mode later.** A commit that finds a directory or a file of its profile
  unsafe (the write rule of section 4 checks at every write) fails, and the profile enters the
  error mode: its epoch moves, its key is dropped, its tokens are zeroized and its copy in
  memory is dropped, as at a sign-out but with nothing deleted. A commit that fails for another
  reason (a full disk, an I/O error) does not: the operation fails, memory and disk both keep
  what they had, and the next sync tries again.

**From #240** the error mode of a profile is its worker's, and the table above and the rules
below hold in it. What is above the profiles is the supervisor's:

- A defect of the state directory, of the `lock` file or of `profiles` puts every profile in the
  error mode, `default` included, since it is under `profiles` now. The supervisor answers the
  requests that need the state with that error itself and runs the steps of 8.1 again at each.
- A failed migration puts `default` in the error mode in the supervisor, with the error of the
  rows of section 5, and no worker serves `default` until a retry succeeds.
- A profile whose `account.json` cannot be looked for (its directory cannot be read) counts as
  existing, so that its worker reports the state error.
- `profiles` (`tyr auth list`) is still not failed by the error of one profile.

The errors are logged without a path above debug level (`TM-LEAK-2`); every line the agent logs
about a profile carries `profile=<name>`, and the
kind of the last failure of the background work is reported by `status` (`ipc-contract.md`
section 6.4, D8 of #44).

## 9. Upgrade, downgrade and an older `tyr`

`v0.4.0` changes no file: `account.json` and `session.json` stay at version 1 and `vault.json`
at version 3, with the same fields (`TM-DISK-3`), and the files of `default` stay in the same
directory. There is no migration. What is new on disk is the directory `profiles`, which exists
only once a named profile signed in.

**`v0.5.0`** (from #240) moves `default` to `profiles/default/` (section 8.1). The files do not
change. An upgrade needs only an agent restart.

**Downgrade from `v0.5.0` is manual.** Stop the agent and move `account.json`, `session.json` and
`vault.json` from `profiles/default/` back into the state directory. A `v0.4.0` agent started
without that sees `default` as logged out. The paragraphs below, on `v0.4.0` and `v0.3.0`, hold
after that move.

**Upgrade.** A `v0.4.0` agent started on a directory that `v0.3.0` wrote reads it as section 8.1
says: the profile `default`, logged in, locked, serving the cache `v0.3.0` synced. No new login
and no forced sync; the background sync runs because it always does. A `lock` file is already
there and is taken. A temporary file that a killed `v0.3.0` `tyr` left is removed at that start.
A cache of `v0.1.0` or `v0.2.0` (version 1 or 2) is read as no cache and replaced by the first
background sync.

A `v0.3.0` agent left running across the upgrade answers the new `tyr` with a version mismatch
(exit 12, D9 of #44) until it is stopped. It opens no state file and holds no lock, so the
`v0.4.0` agent started in its place takes the directory at once.

**An older `tyr` beside a running `v0.4.0` agent.** Both binaries cannot be upgraded apart
(D9), but an old `tyr` can stay on the `PATH`. Checked on 2026-12-23 with the released `v0.3.0`
binary (`x86_64-unknown-linux-musl`), a synthetic state directory in the format above, and a
stand-in for the agent, because no `v0.4.0` agent existed before #194: a process that answers
`hello` with protocol `2` and holds the `flock` on `lock`, which is what this document and D9
make the agent do.

| `v0.3.0` command | Result | State files |
| :-- | :-- | :-- |
| `tyr vault lock`, `tyr vault unlock`, `tyr item list`, `tyr item get`, `tyr folder list`, `tyr folder create`, `tyr item delete`, `tyr auth logout` | exit 12: `the agent speaks another protocol version` | unchanged |
| `tyr vault sync` | exit 18 (`state_busy`) after its wait bound: it takes the lock before anything else and never gets it | unchanged |
| `tyr auth status` | exit 0: it reads `account.json` and `session.json` and prints the account | unchanged (read only) |
| `tyr vault status` | exit 0: `agent: incompatible (restart tyr-agent to match this tyr)` and the `synced_at` of `vault.json` | unchanged (read only) |
| `tyr auth login` | exit 2, `already_logged_in`, when a session exists | unchanged |

So an old `tyr` changes nothing under a running agent, and its two status commands still read
the files of `default`, which is harmless: the agent replaces a file by rename, so a reader sees
a whole one. The `lock` file is what makes `tyr vault sync` safe: in the same run without the
`flock` held, that command went on to the network (exit 7 against the synthetic server name),
where with a real server it would have refreshed the token and rewritten `session.json` and
`vault.json` under the agent. **Not run**: `tyr auth login` of `v0.3.0` with no session beside
the agent. By its documented order (`cli-surface.md` section 3.1 of `v0.3.0`) it signs in to the
server and then takes the lock, so it ends with exit 18 and nothing written.

**Downgrade.** Stop the `v0.4.0` agent and start the `v0.3.0` one. The files of `default` need
nothing: they are the files `v0.3.0` writes. Checked in the same run, with no agent and no lock
held: `tyr auth status` and `tyr vault status` of `v0.3.0` exit 0 on the directory, `tyr item
list` and `tyr folder list` exit 11 (they want an agent, as always), and `tyr auth logout` exits
0 and leaves `account.json` and `lock` only.

**A downgrade does not sign the named profiles out.** `v0.3.0` knows `default` only. Checked the
same day with a synthetic profile `work` under `profiles`: `tyr auth status`, `tyr vault status`
and `tyr auth logout` of `v0.3.0` behave as above, and after the logout
`profiles/work/session.json` and `vault.json` are still there, byte for byte. So a refresh token
of every named profile stays on disk, `0600` under `0700` directories, used by nothing, until a
`v0.4.0` agent is started again or the person removes `profiles`. **Before a downgrade, run
`tyr auth logout --all` with `v0.4.0`**, which leaves an `account.json` per profile and no token.
Nothing else of `v0.4.0` is left behind for a downgrade to clean: the outcome of the background
sync and the state of the notification channel are kept in memory only.

## 10. The move, story by story

This section is the record of the delivery; the interim rules of 10.1 and 10.3 hold in no release.
The stories landed in this order: #194, then #195, then #197, then #196, then #198, and after
them #208, filed from #66. `main` worked after each (D10 of #44) and no release was cut in
between. Two things arrived late:

- **The regime of sections 4, 6, 7 and 8 holds from #196.** Until then the CLI still patches
  `vault.json` and refreshes `session.json` for the write commands, so the agent cannot own the
  directory yet: **it behaves as one more `v0.3.0` command** towards the files (10.1).
- **The named profiles came with #208** (M11). #194 to #198 implemented `default`
  only: their agent refuses a request that names another profile (`ipc-contract.md` section
  6.1), never opens `profiles` and has one of everything that this document makes per profile.
  They build it per profile all the same (the entry of a profile holds its epoch, stamp, queue,
  commit lock, refresh, key slot and copy in memory), so that the last story adds the table and
  the directories, not a second design.

### 10.1 The rules until #196

- **The `flock`, per operation.** Every operation of the agent that changes the state or gives a
  key to the slot takes the exclusive `flock` on `lock` for itself, as the commands of `v0.3.0`
  did: a sync, a sign-in (after the server sign-in, until `session.json` is written and its first
  sync ended), a sign-out, an unlock (until the key is in the slot). Each opens the file anew, so
  two operations inside one agent exclude each other exactly as two processes do, and the agent
  and a write command of the CLI exclude each other the same way.
- **The wait bound** is the 45 seconds of `v0.3.0`, and an operation that does not get the lock
  ends as `state_busy`, having changed nothing. `TYR_STATE_LOCK_WAIT_MS` shortens it in the agent
  and, until #196, in the CLI.
- **Read again under the lock.** The agent does not trust memory for what a CLI write may have
  changed: under the lock it reads `session.json` (the refresh token may have been replaced) and
  `vault.json` from disk. The access token may stay in memory. The reads (#195) load `vault.json`
  from disk for each request and take no lock, as the pure readers of `v0.3.0` did.
- **The epoch and the stamp exist from #194**, because sign-in, sign-out and unlock are the
  agent's from then on (section 6.2, `ipc-contract.md` section 9). An unlock compares its stamp
  under the lock. The write commands of the CLI keep their own comparison of the email, the KDF
  and the protected key under the lock until #196, since they still read the files.
- **`TM-MEM-14` holds throughout.** `tyr vault lock`, the idle timer and exit never take the
  `flock`. A sign-out drops the key first and takes the `flock` after; if the bound passes it
  ends as `state_busy` with the key gone and the disk as it was, as in `v0.3.0`. This is the one
  interval in which a sign-out, a sign-in or an unlock can answer `state_busy`.
- **No lifetime lock, no sweep at start, no error mode.** A second agent on the same directory is
  not refused yet; the two serialise like two commands. A state error is found by the operation
  that reads the files and reported by it; a background sync that meets one does not sync, except
  that an unreadable cache alone is replaced (section 8.2).

### 10.2 What each story brings

| Story | Of this document |
| :-- | :-- |
| #194, the account commands and the sync | Sign-in, sign-out, the account's status, unlock and `tyr vault sync` run in the agent under 10.1, for `default`. The epoch and the stamp. The order of a sign-out is that of section 6.5 with the `flock` in the place of the commit lock. The CLI stops opening `account.json` and `session.json` for these commands |
| #195, the reads | The reads run in the agent and load the cache from disk per request. The CLI stops reading `vault.json` for them |
| #197, the periodic sync | The background sync, under 10.1 (10.3) |
| #196, the writes | The switch, in one PR: the `flock` held for the agent's life, the copy in memory as the authority, the queue, the commit lock, the single token refresh, the sweep at start and the error mode. The CLI opens nothing and takes no lock; the per-operation use of the `flock` and the CLI's reading of `TYR_STATE_LOCK_WAIT_MS` go |
| #198, the notification sync | Nothing of this document changes: a notification asks for a sync, which takes its turn (section 6.4), and the connection ends with its epoch (section 6.2) |
| the story of #66 | Section 2.1: the directory `profiles`, the profile table and the limit of 8, the profiles found at start, the error mode per profile, the turn at the KDF shared by the profiles, `lock --all` and the sign-out of every profile |

### 10.4 The split (`v0.5.0`)

| Story | Of this document |
| :-- | :-- |
| #238, the worker | `tyr-agent-worker` serves `profiles/<name>/` for every name, `default` included, takes no `lock` and takes the turn at the KDF by `flock`. Its backend lists no profile and opens no other name. The state directory itself is made by the supervisor. The one agent behaves as before |
| #239, the supervisor | As `tyr-agent-supervisor`, not shipped: the `lock`, the profile table and reservations, the migration of section 8.1, the split sign-out of every profile. The one agent is untouched; on a state directory that the supervisor migrated it sees `default` as logged out |
| #240, the switch | The supervisor becomes `tyr-agent`, and a person meets the migration |

### 10.3 The background sync before the switch (#197)

Between #197 and #196 a sync that nobody started runs under the per-operation `flock`:

- **It takes the `flock` like `tyr vault sync`**: first, then it reads the session and the cache
  from disk, and it holds the lock until the rename of `vault.json` ended. It waits for the lock
  on the thread of its own run; nothing else in the agent waits with it.
- **When the bound passes** it did not run: nothing was sent and nothing changed. It is not a
  failure of the server, and the timing policy schedules the next one as after any run that did
  not happen. This can occur behind a write command of the CLI that holds the lock for two
  requests.
- **A sign-out during its request** waits for the lock, behind the sync, for one request timeout
  at most (30 seconds, under the bound), then deletes the cache the sync wrote and the session.
  The key was dropped before the wait. A sync that waited behind a sign-out finds no session
  under the lock and stops.
- **A write command of the CLI during its request** waits for the lock the same way, then reads
  the cache the sync wrote, as it reads everything again under the lock. A background sync that
  is due while a write holds the lock waits, and runs on top of the write's patch.
- **A prompt of a CLI command** holds no lock, so a background sync is never delayed by one.
- **`tyr vault lock` and the idle timer never wait** for any of this: they do not take the
  `flock`, and the wait for it is never made while the mutex of the key slot is held.
