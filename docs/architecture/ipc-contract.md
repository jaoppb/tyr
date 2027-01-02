# CLI-to-agent IPC contract

## 1. Purpose, scope, and status

This document defines the contract between the `tyr` CLI and `tyr-agent`. It contains no code; the
examples use synthetic values only, and nothing is copied from `bitwarden/clients`,
`bitwarden/sdk-internal`, or `vaultwarden`.

Status: protocol version `2`, current through `v0.5.0` (designed in #192). Protocol version
`1` (`v0.1.0` to `v0.3.0`) is in the Git history of this file at the tag `v0.3.0`; what became of
each of its requests is [section 6.24](#624-the-requests-of-protocol-1).

`v0.5.0` keeps protocol `2` and splits the agent into a **supervisor** on the public socket and
one **worker** per profile (designed in #237, [section 11](#11-the-supervisor-and-the-private-link-v050)).
From `v0.5.0` "the agent", as a CLI sees it, is the supervisor and its workers together; until
`v0.4.0` it was one process.

In scope:

- Transport, framing, encoding, and versioning.
- The use-case requests: one per thing a command does (`threat-model.md`, `TM-SOCK-10`), each with
  its fields, its answer, its errors, its time bound and its idle-timer rule.
- Profiles: several accounts in one agent (#66).
- Error codes, time bounds, concurrency inside the agent, the agent lifecycle, and the split of
  work between CLI and agent.
- What each story of the move adds to and removes from the socket ([section 9](#9-the-move-story-by-story)).

Out of scope: the wire contract of the notification channel (`bitwarden-contracts.md`, #190), the
state files and what serialises changes of them (`local-state.md`, #193), the SSH agent
(`v0.6.0`), events pushed to a CLI connection, any transport other than a UNIX socket, and
Windows.

| Topic                                                  | Section |
| ------------------------------------------------------ | ------- |
| Split of responsibilities                              | 2       |
| Transport, framing, chunked answers, versioning        | 3, 4, 5 |
| Requests, answers, secrets on the wire                 | 6       |
| Error codes                                            | 7       |
| Lifecycle, time bounds, concurrency, the idle timer    | 8       |
| The move story by story, and what is not in `v0.4.0`   | 9       |
| Risks and references                                   | 10      |
| The supervisor and the private link (`v0.5.0`)         | 11      |

Where this document decides something the issues did not state, the text says "decided here".

## 2. Responsibilities

The agent runs the use cases. The user key never crosses the socket and never exists in the CLI;
from `v0.4.0` neither does a token, a cipher object or a state file (`TM-DISK-9`, `TM-SOCK-10`).

| Concern                                             | Until `v0.3.0` | From `v0.4.0` |
| --------------------------------------------------- | -------------- | ------------- |
| Flags, prompting, the pinentry, rendering           | CLI            | CLI           |
| Generating a password (`--generate`, `password generate`) | CLI      | CLI           |
| Reading and writing `config.toml` (`tyr config`)    | CLI            | CLI; the agent reads its own tables once at start |
| Sign-in, sign-out, the tokens and their refresh     | CLI            | agent         |
| Sync, on a command                                  | CLI            | agent         |
| Sync in the background, the notification connection | nobody         | agent         |
| Reading and writing the state directory             | CLI            | agent         |
| Selection, URI matching, the read view, the picker's candidates | CLI (matching: agent) | agent |
| The write commands: refusals, encryption, the request, the cache update | CLI (encryption: agent) | agent |
| Opening a blob cipher                               | agent          | agent         |
| Computing the TOTP code from its secret             | agent          | agent         |
| Every KDF run                                       | agent          | agent         |
| Unwrapping and holding the user key                 | agent          | agent         |
| The lock timer                                      | agent          | agent         |

The CLI is flags, prompts and rendering. It checks its command line by syntax; every rule of the
model is checked by the use case in the agent and comes back as an error of the request
(`crate-layout.md` section 4). For a
request of this protocol the agent asks nobody (`TM-LEAK-5`; from `v0.6.0` a worker starts
pinentry for the SSH sockets only, `ssh-agent-contract.md` section 10):
whatever a use case needs from the person arrives in the request.

The split was delivered in three stories; until the last one the CLI still did what had not moved
([section 9](#9-the-move-story-by-story)).

From `v0.5.0` the agent's side of the table is two processes:

| Concern | Supervisor (`tyr-agent`) | Worker (`tyr-agent-worker`, one per profile) |
| :-- | :-- | :-- |
| The public socket, `hello`, routing by `profile` | yes | no |
| `config.toml` | reads it, once | never opens it: settings are its arguments |
| The state `lock`, the profile table, the limit of 8, the migration of `default` | yes | no |
| The state files of a profile, its queue, commit lock, epoch and stamp | no | yes |
| Network, TLS, server answers | no | yes |
| Secrets of a request or an answer | in transit only | yes |
| User key, tokens, cache, KDF runs | never | yes |
| The lock timer and the background sync | no | yes |

The supervisor starts `tyr-agent-worker` and no other program (`TM-LEAK-5`); a worker starts no
child process.

## 3. Transport

The transport is a UNIX stream socket (see `unix(7)`).

Socket path rule, computed identically by the agent and the CLI:

1. If `TYR_AGENT_SOCK` is set and non-empty, use its value as the full socket path.
2. Otherwise, if `XDG_RUNTIME_DIR` is set, use `$XDG_RUNTIME_DIR/tyr/agent.sock` (see the XDG Base
   Directory Specification).
3. Otherwise, on macOS from `v0.5.0`, if `HOME` is set and not empty, use
   `$HOME/Library/Application Support/tyr/agent.sock`: the temporary directory is cleared, and
   launchd needs a path that stays. Only the last level, `tyr`, is created (mode `0700`).
4. Otherwise (Linux, or macOS with no `HOME`), use `<temp dir>/tyr-<uid>/agent.sock`, where `<temp
dir>` is the system temporary directory (`std::env::temp_dir()`) and `<uid>` is the numeric user id.

An empty `XDG_RUNTIME_DIR` counts as unset, as does an empty `TYR_AGENT_SOCK` or `HOME`. A
private socket adds 4 bytes to the path (section 11.2), and the macOS default fits `sun_path` (104
bytes) for a user name of up to 32 bytes.

Whichever step supplies the path, the socket's parent directory must be a real directory (not a
symbolic link), owned by the user, with mode exactly `0700` (`TM-SOCK-1`, `TM-SOCK-6`). The agent
creates the last level when it is missing and refuses to start otherwise. The CLI applies the same
rule and also requires the socket file to be a socket owned by the user before it connects
(`TM-SOCK-9`); if the check fails it does not connect and treats the agent as absent.

Socket and directory permissions, and peer credential checks, are owned by the threat model (#6).
This document assumes that only the intended user can connect.

One agent holds every profile of the user (section 6.1, #66). A second agent on another socket,
selected through `TYR_AGENT_SOCK`, stays possible; it needs a state directory of its own
(`local-state.md` section 6).

From `v0.5.0` the path above is the **public socket** and the supervisor is who listens on it; the CLI
computes it as before and knows of no other. The supervisor also listens on one **private
socket** per worker ([section 11.2](#112-the-private-sockets)).

## 4. Framing and encoding

- Newline-delimited JSON (the JSON Lines / NDJSON convention): one UTF-8 JSON object per line, in
  both directions. JSON follows RFC 8259.
- The maximum line length is 1 MiB (1,048,576 bytes), newline included, in both directions. It
  bounds the agent's memory per connection. A longer request line is answered with `too_large`
  (`id` `null`) and the connection is closed without reading the rest. The reader is bounded: it
  never buffers more than the line limit.
- Every request is an object with `id` (a string or integer chosen by the CLI) and `type` (the
  request name). Every answer line echoes the same `id`.
- An answer line is an object with `id` and either `ok` (an object) or `error` (the object of
  [section 7](#7-error-codes)).
- Requests on one connection are answered in order: the agent reads the next request of a
  connection only after it answered the one before. The agent serves several connections at once.
- Receivers ignore unknown fields. Senders never rely on a receiver acting on them.
- A line that is not valid JSON, or not an object, is answered with `invalid_request` (with `id`
  `null` when none could be read), and the connection stays open. So is a request whose `id` is
  missing or is neither a string nor an integer (`id` `null`), and one whose `type` is missing or
  is not a string (the `id` is echoed).

### 4.1 Chunked answers

Decided in #192 (P1). An answer that does not fit one line is sent as several lines for the one
request. There are no pages and no larger line.

- Only the requests whose section says "chunked" may answer so: `item-list`, `folder-list`,
  `profiles`, and `item-get` and `item-totp` when they answer candidates.
- Every answer line of the request carries the request's `id`. Every `ok` line carries `final`, a
  boolean: `false` on a line that another follows, `true` on the last. A request that is not
  chunked answers one line and its `ok` has no `final`; an absent `final` means `true`.
- Each line is at most 1 MiB. The agent starts a new line before an entry would pass the limit; an
  entry is never split. A single entry that cannot fit a line fails the request with `too_large`.
- The array of the answer (`items`, `folders`, `profiles`, `candidates`) is the concatenation of
  the arrays of the lines, in order. A line's array may be empty. Every other field of the answer
  is on the final line only.
- An `error` line ends the request, also after `ok` lines: the answer is then the error alone and
  the CLI discards the chunks it holds. No line follows an `error` line or a `final: true` line.
- **One snapshot.** The agent reads the cache once, decrypts once and sorts once for the whole
  answer; a sync that lands meanwhile shows in the next request.
- **The CLI prints nothing before the final line**, so a failed list leaves stdout empty. It holds
  the chunks in zeroizing buffers and bounds what it accepts: at most 256 lines for one request
  (256 MiB); beyond that it closes the connection and fails with `internal`.
- The agent writes a chunk only when the connection takes it; a CLI that stops reading stops the
  request, and the agent drops what it decrypted when the connection closes
  ([section 8.2](#82-time-bounds)).

```json
{"id": 7, "type": "folder-list"}
{"id": 7, "ok": {"final": false, "folders": [{"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3b01", "name": "ZXhhbXBsZQ=="}]}}
{"id": 7, "ok": {"final": true, "folders": [], "skipped": 0}}
```

## 5. Versioning

Each connection opens with a `hello` exchange before any other request. A non-`hello` request
before it is answered with `invalid_request`. `hello` needs an integer `protocol`, otherwise it is
`invalid_request`. A second `hello` on the same connection is answered again by the same rules.
After `hello`, a well-formed request whose `type` the agent does not implement (any unknown name,
and every removed request of protocol 1) is answered with `unsupported` and the connection stays
open.

- The protocol version is one integer. This document defines version `2` (D9 of #44).

- The `hello` answer carries the agent's protocol version, its build version string, and a
  capability list (strings).

- **A peer of another version.** The agent answers `hello` with its own version whatever the CLI
  sent, and closes the connection after the answer when the two differ. So:

  | CLI | Agent | What happens |
  | :-- | :-- | :-- |
  | `v0.4.0` (protocol 2) | `v0.3.0` or older (protocol 1), typically left running across an upgrade | the answer says `1`; the CLI stops with exit 12 (`agent_version_mismatch`) and the message to stop the agent and start it again. It sends nothing else: no password reaches the old agent |
  | `v0.3.0` or older (protocol 1) | `v0.4.0` (protocol 2) | the answer says `2`; that CLI stops with its own exit 12 and the same message, and the agent closes the connection |

  The CLI and the agent are therefore upgraded together, and the agent is restarted after an
  upgrade (`cli-surface.md` section 4).

- **The capability list is reset.** A protocol 2 agent announced `"capabilities": []` until
  `v0.5.0`, whose supervisor announces `["stop"]` (section 6.26). The names
  of protocol 1 (`totp`, `uri-match`, `encrypt`, `encrypt-compare`, `blob`) are retired and never
  announced again with another meaning: what they named is part of protocol 2 or gone
  ([section 6.24](#624-the-requests-of-protocol-1)). The CLI of `v0.4.0` reads no capability.

- The version stayed `2` across the three stories of the move: no release was cut between them
  ([section 9](#9-the-move-story-by-story)).

- After `v0.4.0`, additive changes are new capabilities and ignored unknown fields, with no
  version bump. The version is bumped only for a change that would break an existing receiver.

- **A new error code, from `v0.5.0`** (#237): `agent_version_mismatch` crosses the socket
  ([section 11.3](#113-the-private-link)). A new code is not one of the additive changes above,
  because a CLI of `v0.4.0` cannot read it: its list of codes is closed, so the answer line does
  not decode and it reports `internal` (exit 1). The version stays `2` all the same (#237): the
  code is sent only for a profile whose worker is of another build, it was added to `tyr-ipc` and
  to the CLI together, and the CLI and the agent are upgraded together.

## 6. Requests and responses

All examples use synthetic values, and lines are shown wrapped where they are long; on the wire
each is one line. The shape of a successful answer is `{"id": ..., "ok": {...}}`.

| Request | Command | Section |
| :-- | :-- | :-- |
| `hello` | every connection | 6.3 |
| `status` | `vault status`; the probe before a prompt | 6.4 |
| `account` | `auth status` | 6.5 |
| `profiles` | `auth list` | 6.6 |
| `sign-in` | `auth login` | 6.7 |
| `sign-out` | `auth logout` | 6.8 |
| `unlock` | `vault unlock`; the unlock of a read or a write | 6.9 |
| `lock` | `vault lock` | 6.10 |
| `sync` | `vault sync` | 6.11 |
| `item-list` | `item list` | 6.12 |
| `item-get` | `item get` | 6.14 |
| `item-totp` | `item totp` | 6.15 |
| `folder-list` | `folder list` | 6.16 |
| `item-create`, `item-edit`, `item-delete`, `item-restore` | the item writes | 6.18 to 6.21 |
| `item-repair` | add the URI checksums stored items lack | 6.25 |
| `folder-create`, `folder-rename`, `folder-delete` | the folder writes | 6.22 |

`tyr password generate`, the `config` noun, `--help` and `--version` send nothing (D13 of #44).

### 6.1 Profiles

Decided in #66 (M1 to M11). An account in the agent is a named **profile**. Every profile that is
signed in is live at once: each has its own session, cache, user key, idle timer, account stamp,
queue of syncs and writes, background sync and notification connection, and is locked or unlocked
on its own (M1, M4). A request acts on one profile and never disturbs another.

- Every request except `hello` and `profiles` has an optional `profile`, a plain JSON string.
  Absent or `null` means `default` (M5, M8). The account of `v0.1.0` to `v0.3.0` is the `default`
  profile.
- A name is 1 to 32 characters of `a-z`, `0-9`, `-` and `_`, starting with a letter or a digit
  (M3). Anything else, a non-string included, is `invalid_request`. The CLI checks the syntax
  first (exit 2).
- A profile exists once it signed in and keeps existing after a sign-out, as the account is kept
  today (`local-state.md`). One agent holds at most 8. A request that names a profile which does
  not exist is answered as for a profile with no session: `not_logged_in` where the request needs
  an account, and the logged-out answer for `status` and `account`. Only `sign-in` creates one; a
  ninth is refused with `usage`, detail `too_many_profiles`.
- From `v0.5.0` the 8 are counted by the supervisor, which keeps the profile table, and a place is
  reserved when a `sign-in` under a new name arrives ([section 11.6](#116-the-cap-of-8)).
- A valid profile name is PUBLIC (`threat-model.md` section 7): it may appear in errors,
  warnings and logs. A value that is not one is never echoed.
- `lock` and `sign-out` take `"all": true` instead of a `profile` (M9, M10).
- The reserved `account` field of protocol 1 is retired; an agent ignores it, as any unknown
  field.
- **Delivery (M11).** #208 implemented the named profiles, `profiles` and `all`; the protocol
  stays `2`.

### 6.2 Secrets on the wire

`TM-MEM-12`, `TM-SOCK-7`, `TM-LEAK-6`. Three kinds of value cross the socket.

- **SECRET, sent by the CLI**: the master password, the TOTP code of the second factor, and the
  password, the TOTP secret and the notes of a write. Each is standard padded base64 (RFC 4648)
  of the value's UTF-8 bytes, never a plain JSON string: base64 needs no JSON escape, so no copy
  of the value escapes the buffers that both ends wipe. An empty value is valid base64 of nothing;
  whether it is accepted is the request's rule.
- **SECRET, answered by the agent**: every decrypted value (a name, a username, a password, a
  URI, notes, a folder name) and the TOTP code of an item, base64 the same way. The agent does not
  check UTF-8 of what it only passes on; a value the CLI cannot print as UTF-8 is the damaged-item
  error of `cli-surface.md` section 8.
- **PRIVATE, sent by the CLI**: the selector, the filters and the non-secret fields of a write (a
  name, a username, a URI, a folder), the server, the email and the CA file path. They are plain
  JSON strings, as they were in argv.

Rules for all of them:

- Both ends zeroize: the CLI its buffers after sending and after printing, the agent every decoded
  value and every decrypted value when the request is answered, the line buffers included. The
  agent keeps no decrypted value after the answer (`TM-MEM-15`).
- **Nothing of a request or an answer is logged**, at any level: a line as a whole is SECRET
  (`threat-model.md` section 7). The agent logs the name of a request, the size of a line, the
  outcome as an error code, and timings.
- **An answer carries only what its command prints** (`TM-LEAK-6`). The table says which answers
  carry decrypted values; no other answer carries one, and no answer carries a key, the protected
  user key, a token, a cipherstring or a cipher object (`TM-SOCK-10`).

| Answer | Decrypted values it carries |
| :-- | :-- |
| `item-list` | the name, the username and the folder name of each listed item |
| `folder-list` | the name of each folder |
| `item-get`, view `human` | the name, the username, the folder name, every URI, the notes. Not the password |
| `item-get`, view `json` | those and the password |
| `item-get`, view `field` | that one field |
| `item-get` and `item-totp`, candidates | the name, the username and the folder name of each candidate |
| `item-totp` | the current code. Never the secret |
| every write, `sign-in`, `sync`, `status`, `account`, `profiles` | none |

A stored TOTP secret is never returned by any request.

### 6.3 `hello`

Carries the CLI protocol version. Returns the agent protocol version, build version, and
capabilities ([section 5](#5-versioning)). It has no `profile`.

```json
{"id": 1, "type": "hello", "protocol": 2}
{"id": 1, "ok": {"protocol": 2, "build": "0.4.0", "capabilities": []}}
```

Errors: `invalid_request`. Class: quick. It does not restart the idle timer.

### 6.4 `status`

Carries nothing but the profile. Returns what `tyr vault status` prints and the account stamp. It
needs no key and works locked and with no session.

```json
{"id": 2, "type": "status"}
{"id": 2, "ok": {"logged_in": true, "stamp": "ZXhhbXBsZS1zdGFtcA", "state": "unlocked",
  "idle_timeout_secs": 900, "last_sync": "2026-01-15T10:30:00Z",
  "background_sync": {"state": "on", "last_success": "2026-01-15T10:30:00Z",
    "last_failure": {"at": "2026-01-15T09:30:04Z", "kind": "server_unreachable"}},
  "notifications": "connected"}}
```

- `logged_in`: whether the profile has a session.
- `stamp`: the **account stamp** (S3 of #193), a string, or `null` with no session. It is opaque:
  1 to 64 characters of the URL-safe base64 alphabet, made by the agent. The CLI never reads it;
  it echoes it in the request that follows a prompt (`unlock`, every write), and the agent
  compares it for equality. What it is made of and when it changes is `local-state.md`'s; it
  changes at least at every sign-in and every sign-out of the profile.
- `state`: `locked` or `unlocked`. `idle_timeout_secs`: the idle timeout in effect for the
  profile, in seconds.
- `last_sync`: the time of the last successful sync of any trigger (the `synced_at` of the cache),
  RFC 3339 UTC, or `null` when there is no cache.
- `background_sync.state`: `on`; `off` (the timer is switched off, or there is no session); or
  `stopped` (the session was rejected, D8 of #44: it stays so until the next sign-in).
  `last_success` is the end of the last successful run started by the timer or by a notification,
  and `last_failure` the end and the kind of the last failed one, each `null` when there was none
  since the agent started or since the last sign-in. They are kept in memory only (`TM-DISK-3`).
  `kind` is the error code the same sync would have answered a command with: `server_unreachable`,
  `rate_limited`, `sync_failed`, `session_expired`, `state_unsafe`, `state_unreadable` or
  `internal`.
- `notifications`: `off` (switched off, no session, or a rejected session), `connecting` (until
  the first attempt of a session ends), `connected`, or
  `unavailable` (the last attempt failed; the agent retries with its backoff).
- The check of the idle deadline runs first, as before every request that reads the lock state.
  `status` does not restart the idle timer.

Errors: `state_unsafe`, `state_unreadable` (S4 of #193), `invalid_request`, `internal`. Class:
quick.

### 6.5 `account`

Carries nothing but the profile. Returns what `tyr auth status` prints, and the stamp.

```json
{"id": 3, "type": "account"}
{"id": 3, "ok": {"logged_in": true, "server": "https://vault.example.test",
  "email": "user@example.test", "stamp": "ZXhhbXBsZS1zdGFtcA"}}
```

`server` and `email` are plain strings, kept across a sign-out and `null` before the first
sign-in of the profile; `stamp` is as in 6.4. Nothing else of the account is answered: no KDF
parameter, no protected key, no device identifier, no CA file path.

Errors: `state_unsafe`, `state_unreadable`, `invalid_request`, `internal`. Class: quick. It does
not restart the idle timer.

### 6.6 `profiles`

Carries nothing. Returns every profile the agent knows, ordered by name: what `tyr auth list`
prints (M10). Chunked. It has no `profile` field.

```json
{"id": 4, "type": "profiles"}
{"id": 4, "ok": {"final": true, "profiles": [
  {"profile": "default", "logged_in": true, "server": "https://vault.example.test",
   "email": "user@example.test", "state": "unlocked", "sync_failure": null,
   "sync_stopped": false, "notifications": "connected"},
  {"profile": "work", "logged_in": true, "server": "https://vault.example.test",
   "email": "work@example.test", "state": "locked",
   "sync_failure": {"at": "2026-01-15T09:30:04Z", "kind": "server_unreachable"},
   "sync_stopped": false, "notifications": "unavailable"}]}}
```

A profile whose state is unsafe or unreadable is listed with `"error": "state_unsafe"` or
`"error": "state_unreadable"` and `null` for `logged_in`, `server`, `email`, `state` and the three
fields below; the
request does not fail for it. A defect above the profiles (the state directory, its `lock` or
`profiles`) is the error of the request, since the list cannot be complete.

`sync_failure`, `sync_stopped` and `notifications` (#243, `cli-surface.md` section 3.27) are the
health of a logged-in profile, and `null` for one that is logged out. `sync_failure` is `null` or
`{"at", "kind"}`, the failure the sync is in now: unlike `last_failure` of 6.4, a later successful
sync of any trigger clears it. `sync_stopped` is a boolean, `true` from a rejected session to the
next sign-in, and `notifications` has the values of 6.4. An absent field means **not reported**
(an agent built before them): `tyr` shows no failure for it, and its `--json` document has the key
with `null`. They are additive, so the protocol stays `2`.

From `v0.5.0` the supervisor answers `profiles`: it asks every worker at the same time and waits at
most 1 second. If one has not answered, the request fails with `internal`, since the list cannot
be complete, and the supervisor logs one `warn` line naming that profile. A worker refused for its
build (11.3) counts as one that has not answered. The worker is not killed: only `lock` kills. No
new value crosses the wire. The cost: one sick profile hides the others in `auth list`, while
`status` of each healthy profile still works.

Errors: `state_unsafe`, `state_unreadable`, `invalid_request`, `internal`. Class: quick. It does not
restart an idle timer.

### 6.7 `sign-in`

Signs the profile in: the prelogin, the KDF, the password grant with the second factor when the
server wants one, the session written, the key held, and the first sync (D4 of #44;
`bitwarden-contracts.md` sections 7, 8 and 10).

```json
{"id": 5, "type": "sign-in", "server": "https://vault.example.test", "email": "user@example.test",
 "ca_file": null, "password": "ZXhhbXBsZS1wYXNzd29yZA==", "totp_code": null}
{"id": 5, "ok": {"outcome": "two_factor_required"}}
{"id": 6, "type": "sign-in", "server": "https://vault.example.test", "email": "user@example.test",
 "ca_file": null, "password": "ZXhhbXBsZS1wYXNzd29yZA==", "totp_code": "MTIzNDU2"}
{"id": 6, "ok": {"outcome": "signed_in", "stamp": "ZXhhbXBsZS1zdGFtcA",
  "sync": {"items": 3, "folders": 1, "synced_at": "2026-01-15T10:30:00Z", "skipped": 0, "unreadable": 0}}}
```

**Request.**

- `server`, `email`, `ca_file`: plain strings or `null` (absent is `null`): what the command line
  said, the path made absolute by the CLI. The agent applies the reuse rule of `cli-surface.md`
  section 3.1 against the stored account: a `null` server or email means the stored one, and none
  stored is `usage` with detail `server_required` or `email_required`; with a `server` in the
  request the CA file is exactly `ca_file`; without one, a non-null `ca_file` replaces the stored
  one and `null` keeps it. The agent validates the three (`usage`, details `server_invalid`,
  `email_invalid`, `ca_file_invalid`) and reads the CA file itself.
- `password`: the master password, base64 (6.2). Required.
- `totp_code`: the code of the second factor, base64, or `null` (absent is `null`).
- `check`: a boolean (absent is `false`). With `true` the request carries no `password` and no
  `totp_code` (either is `invalid_request`), and the agent runs only the steps that need none:
  the state, the session, the profile limit and the three fields. It answers `{}` or the error,
  contacts no server and changes nothing. The CLI sends it before it prompts, so that a login
  that is going to be refused asks no password.

**The dialogue** (P2 of #192). The agent keeps nothing between two `sign-in` requests.

1. The CLI sends the check, then asks the password and sends `sign-in` with `totp_code: null`.
2. When the server asks for a second factor and offers TOTP, the agent answers `{"outcome":
   "two_factor_required"}`, having written nothing, and zeroizes everything it derived
   (`TM-MEM-1`). When the server offers no TOTP method it is `unsupported_two_factor`.
3. The CLI, which kept the master password in its zeroizing buffer, asks for the code and sends a
   second, complete `sign-in` with the password and the code. The agent runs the prelogin and the
   KDF again.
4. A `sign-in` with a code for an account that wants none ignores the code.

A sign-in without a second factor runs the KDF once; one with a second factor runs it twice. A CLI
that disappears between the two requests leaves nothing in the agent.

**Answer.** `outcome` is `two_factor_required` (alone) or `signed_in`, with:

- `stamp`: the new account stamp.
- `sync`: the answer of `sync` (6.11) for the first sync, or `null` when it failed; then
  `sync_error` is the error object ([section 7](#7-error-codes)) of that sync. **A failed first
  sync keeps the sign-in** (`cli-surface.md` section 3.1): the session is written and the key is
  held.

**Order in the agent**, a failure stopping at its step: the state (`state_unsafe`,
`state_unreadable`); a session that exists (`already_logged_in`); the profile limit; the fields;
the prelogin; the KDF; the grant; then, under what serialises a sign-in (`local-state.md` section
6), the check again that no session exists, the cache left from before deleted, the key verified
and held, the session written; then the first sync, queued as any sync
([section 8.3](#83-concurrency-inside-the-agent)). The sign-in is all or nothing up to the
session; a sign-in never waits behind a sync or a write and never answers `state_busy`.

From `v0.5.0` the profile limit is checked by the supervisor before the request reaches a worker
(11.6), so for a new name the ninth is refused before the other steps; the rest of this order is
the worker's.

Errors: `already_logged_in`, `usage` (the details above and `too_many_profiles`),
`wrong_password`, `wrong_totp_code`, `unsupported_two_factor`, `client_version_refused`,
`server_unreachable` (details `network`, `certificate`, `not_understood`), `rate_limited`,
`unsupported` (a KDF outside `bitwarden-contracts.md` section 12), `state_unsafe`,
`state_unreadable`, `invalid_request`, `too_large`, `internal`. The classification of the
server's answers is `bitwarden-contracts.md` section 8.1, by status and structure.

Class: network. The idle timer of the profile starts on `signed_in`.

### 6.8 `sign-out`

Signs the profile out (`TM-MEM-4`; the order is S8 of #193, `local-state.md`): the key is dropped
at once, the account epoch ends, the background work and the notification connection stop, the
tokens are zeroized, the cache and then the session are deleted. The server, the email and the
device identifier are kept. No server call is made.

```json
{"id": 7, "type": "sign-out"}
{"id": 7, "ok": {}}
{"id": 8, "type": "sign-out", "all": true}
{"id": 8, "ok": {"signed_out": 2}}
```

- **It never waits and never answers `state_busy`** (S1, S7). A sync or a write of the profile
  that is in flight sends nothing more and commits nothing; what its own CLI gets is
  [section 8.3](#83-concurrency-inside-the-agent).
- `"all": true` (M10) drops every key, then signs out every profile that has a session, and
  answers the number in `signed_out`; `profile` together with `all` is `invalid_request`. It tries
  to leave the error mode first. When a profile is still in it, or `profiles` or the state
  directory cannot be used, the answer is `state_unsafe` or `state_unreadable` after the others
  were signed out. `not_logged_in` is the answer only when every profile could be read and none
  has a session, so `ok` means no profile the agent holds has a token on disk.
- A sign-out that could not delete a file leaves the disk saying "logged in": the agent answers
  `internal`, holds no key, and the command can be run again (S8).
- From `v0.5.0`, `"all": true` is the supervisor's. It first drops every key, as 6.10 does. Then it
  sends a `sign-out` to every worker **at the same time**, starting again first a worker that was
  killed, since its files must be deleted, and gathers the answers. A worker silent for 25 seconds
  counts as `internal` for its profile; that bound sits under the CLI's 30. A worker refused for
  its build (11.3) counts the same. Every profile is tried. `signed_out` counts those that had a
  session and were signed out. When any failed, the request answers one failure: a state error
  before any other, and among equals that of the first profile in the order of the names.
  `not_logged_in` is the answer only when every worker answered and none had a session.

Errors: `not_logged_in`, `state_unsafe`, `state_unreadable`, `invalid_request`, `internal`. Class:
local. It needs no key.

### 6.9 `unlock`

Carries the master password and the account stamp. The agent reads the email, the KDF and the
protected user key of the profile's session itself, runs the KDF, unwraps the user key and holds
it (`bitwarden-contracts.md` sections 10.1 and 10.4). It uses no network and writes nothing to
disk.

```json
{"id": 9, "type": "unlock", "password": "ZXhhbXBsZS1wYXNzd29yZA==", "stamp": "ZXhhbXBsZS1zdGFtcA"}
{"id": 9, "ok": {}}
```

- `password`: base64 (6.2). `stamp`: the stamp the CLI was given by the answer that made it
  prompt: the `stamp` of a `locked` error ([section 7](#7-error-codes)), or of `status`.
- **The stamp is checked before the password is tried** (S3 of #193, P10 of #192 as corrected). A
  stamp that is missing, not a string, or not the profile's current one is `not_logged_in` with
  detail `account_changed`; no KDF runs and nothing is handed over. So is a session that is gone.
  It is checked again when the key is installed: a sign-out that landed during the KDF wins.
- `unlock` while unlocked replaces the held key only after the new one verified. A failed
  `unlock` changes nothing: the agent keeps the old key and the old deadline.
- Every check that needs no key (the KDF kind and bounds, the protected key syntax and type) runs
  before the derivation.
- The agent runs one KDF at a time for all profiles; a second `unlock` or `sign-in` waits its
  turn.

| Case | Code |
| :-- | :-- |
| No session, or a stale or missing stamp | `not_logged_in` (detail `account_changed` for the stamp) |
| MAC mismatch on the protected key | `wrong_password` |
| A stored KDF of an unknown kind or outside the bounds of `bitwarden-contracts.md` section 12, or a protected key of a type other than 2 | `unsupported` |
| Missing field, wrong JSON type, bad base64 | `invalid_request` |
| The KDF failed at run time, the worker panicked, or the unwrapped key is not 64 bytes | `internal` |

Errors: those, `state_unsafe`, `state_unreadable`, `too_large`. It never answers `state_busy`.
Class: KDF. A successful `unlock` starts the idle timer, also a re-unlock.

### 6.10 `lock`

Drops the user key of the profile; the agent keeps running and the profile stays signed in, with
its background work (`TM-MEM-3`). It succeeds when already locked, with no session and for
`default`. A named profile the agent does not hold is `not_logged_in`, decided from the profile
table in memory: nothing is read and nothing waits (`TM-MEM-14`).

```json
{"id": 10, "type": "lock"}
{"id": 10, "ok": {}}
{"id": 11, "type": "lock", "all": true}
{"id": 11, "ok": {}}
```

- `"all": true` (M9) drops every key in the agent in one step; `profile` with `all` is
  `invalid_request`.
- **It never waits** (`TM-MEM-14`): it takes no queue and nothing that a network or a disk
  operation holds, never reads the state, and so works with an unsafe or unreadable state. A use
  case in flight gets `locked` at its next use of the key
  ([section 8.3](#83-concurrency-inside-the-agent)).
- From `v0.5.0` the supervisor sends `lock` to every worker concerned at the same time, each on its
  own connection, and waits for none before it sends to the next, for one profile as for all. **A
  worker that has not answered within 1 second is killed with `SIGKILL`**: a dead process holds no
  key. The answer is `ok` either way, and the worker is started again (11.5), locked. The bound
  sits under the 2 seconds the CLI gives the quick class. Accepted risk: on a badly overloaded
  machine a healthy, slow worker can be killed, which abandons its sync or write in flight (a
  write then reports `outcome_unknown`).

Errors: `not_logged_in`, `invalid_request`, `internal`. Class: quick.

### 6.11 `sync`

Fetches the vault of the profile and replaces its cache: the one code path of the periodic sync,
of a notification and of `tyr vault sync` (D6 of #44). It needs a session, not the key.

```json
{"id": 12, "type": "sync"}
{"id": 12, "ok": {"items": 3, "folders": 1, "synced_at": "2026-01-15T10:30:00Z", "skipped": 0, "unreadable": 0}}
```

- `items` and `folders` count what the read view and the folder list hold after the sync;
  `skipped` counts the entries that could not be held (`bitwarden-contracts.md` section 9.1) and
  `unreadable` the ciphers kept in a format `tyr` cannot read (`local-state.md` section 3). The
  CLI turns the two into the warnings of `cli-surface.md` section 3.6.
- **A `sync` that arrives while a sync of the profile runs joins it** (P4 of #192): it waits for
  that run and answers its result, whatever started the run. Several joiners share one run. A
  `sync` that arrives while a write runs is queued behind it
  ([section 8.3](#83-concurrency-inside-the-agent)).
- Every run refreshes the access token when it has none that is valid; a `401` on `/sync`
  refreshes once and retries once, and a second `401` is `sync_failed`. A rejected refresh token,
  and a `profile.key` that is not the session's protected key, are `session_expired`: the session
  file and the cache are kept and the background work of the profile stops (D8).
- A failed sync leaves the previous cache untouched.

Errors: `not_logged_in` (also a sync interrupted by a sign-out), `session_expired`,
`server_unreachable` (details as 6.7), `rate_limited`, `sync_failed`, `state_busy`,
`state_unsafe`, `state_unreadable`, `invalid_request`, `internal`. Class: network. It does not
restart the idle timer.

### 6.12 `item-list`

Lists the personal login items of the read view (`local-state.md` section 3). Chunked.

```json
{"id": 13, "type": "item-list", "trash": false, "folder": null, "name": null, "uri": "https://example.test/login", "default_match": 0}
{"id": 13, "ok": {"final": true, "items": [
  {"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a01", "name": "ZXhhbXBsZQ==", "username": "YWxpY2U=", "folder": null}],
  "skipped": {"items": 0, "folders": 0, "uris": 0}}}
```

**Request.**

- `trash`: a boolean (absent is `false`): the trashed items instead of the untrashed ones.
- `folder`, `name`, `uri`: plain strings or `null` (absent is `null`): the filters of
  `cli-surface.md` section 3.8, applied by the agent. An empty string is a filter that matches
  nothing.
- `default_match`: an integer from 0 to 3 or 5 (the numbers of `bitwarden-contracts.md` section
  19.1, never 4): the rule of a URI that has none of its own. It is the CLI's
  `cli.default_uri_match` (P12 of #192): the agent never reads the `cli` table. Required when
  `uri` is given, ignored otherwise; any other value is `invalid_request`.

**Answer.** `items` in the order of `cli-surface.md` section 3.8, each with `id` (a plain string),
`name` (base64), `username` and `folder` (base64 or `null`). On the final line, `skipped`: the
number of `items` and `folders` that could not be decrypted and were left out, counted over the
whole cache before the filters, and of `uris` that could not be decrypted and were not checked
(only with `uri`).

- Only names, usernames and folder names are decrypted, and URIs when `uri` is given; nothing else
  of an item is.
- When the cache holds at least one entry to decrypt and none could be, the request fails with
  `internal`, detail `undecryptable`.

Errors: `locked`, `not_logged_in`, `not_synced`, `state_unsafe`, `state_unreadable`,
`invalid_request`, `too_large`, `internal`. Class: local. It restarts the idle timer when it is
answered `ok` on the final line ([section 8.4](#84-the-idle-timer)).

### 6.13 The item selector

`item-get`, `item-totp`, `item-edit` and `item-delete` name one item with the same object,
`selector`. The agent applies `cli-surface.md` section 6 to it; the CLI sends what was typed.

```json
{"item": "example-shared", "username": "bob", "folder": null, "uri": null, "default_match": 0}
```

- `item`: a plain string: an ID, a URL or a name, as typed. Required unless `id` is given.
- `username`, `folder`, `uri`: the narrowing flags, plain strings or `null`.
- `default_match`: as in 6.12. Required: `item` may be a URL.
- `id`: a plain string, instead of `item` and the three flags: exactly the item with that ID, with
  no narrowing and no fallback to a name. The CLI sends it for an item the person chose in the
  picker. `id` together with `item`, `username`, `folder` or `uri` is `invalid_request`.

Outcomes: one match; `no_match`; `ambiguous_match` with `candidates`, the IDs in the order of
`item list` (at least two); `internal` with detail `item_undecryptable` for an ID whose item is in
the cache but cannot be decrypted, and `undecryptable` when nothing could be. Every selecting
answer carries `skipped` as 6.12 does (on an error too, as a field of the error object), so that
the CLI writes the warnings whatever the outcome.

**Candidates for the picker** (P11 of #192; `cli-surface.md` section 6.1). `item-get` and
`item-totp` take two more fields beside `selector`:

- `candidates`: a boolean (absent is `false`). The CLI sets it only when its picker can open.
- `fuzzy`: a boolean (absent is `false`): the CLI's `cli.fuzzy_match`. Ignored without
  `candidates`.

With `candidates: true`, when the selection ends in two or more matches, or in no match and at
least one fuzzy one (`fuzzy: true`), the agent answers, chunked, in place of the error:

```json
{"id": 14, "ok": {"final": true, "outcome": "candidates", "exact": 2, "candidates": [
  {"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a02", "name": "ZXhhbXBsZQ==", "username": "Ym9i", "folder": null},
  {"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a03", "name": "ZXhhbXBsZQ==", "username": "Y2Fyb2w=", "folder": null}],
  "skipped": {"items": 0, "folders": 0, "uris": 0}}}
```

`candidates` are in the order the menu shows: the exact matches in the order of `item list`, then
the fuzzy ones in the order of section 6.1. `exact` is the number of exact ones (0 when all are
fuzzy). Matching and ordering are the agent's; the CLI draws the menu and sends the chosen ID in a
second request with `selector: {"id": ...}`. The agent keeps nothing between the two; if the item
is gone meanwhile the second request is `no_match`, and if the vault locked it is `locked`. A
single exact match is answered directly, with no candidates. The write requests never answer
candidates and never match fuzzily.

### 6.14 `item-get`

Returns one item, with only the parts its view prints.

```json
{"id": 15, "type": "item-get", "selector": {"item": "example-unique", "default_match": 0}, "view": "field", "field": "password"}
{"id": 15, "ok": {"outcome": "item", "value": "ZXhhbXBsZS12YWx1ZQ==", "skipped": {"items": 0, "folders": 0, "uris": 0}}}
```

- `selector`, and optionally `candidates` and `fuzzy` (6.13).
- `view`: `human`, `json` or `field`. `field` (required with the view `field`, refused otherwise):
  `id`, `name`, `username`, `password`, `uri`, `notes` or `folder`.
- **Answer**, `outcome` `item`:
  - view `human`: `item` with `id`, `name`, `username`, `has_password`, `uris` (an array of base64
    strings in the stored order), `folder`, `has_totp`, `notes`. The password is not decrypted.
  - view `json`: the same and `password` (base64 or `null`), without `has_password`.
  - view `field`: `value` (base64) alone: that field, `uri` being the first URI. A field the item
    does not have is `field_absent`, decided before anything of it is decrypted.
  - Absent values are `null`; `id` is a plain string and the two flags are booleans.
- A field that cannot be decrypted is `internal`, detail `item_undecryptable`: no partial item.
- The TOTP secret is never decrypted for this request.

Errors: `locked`, `not_logged_in`, `not_synced`, `no_match`, `ambiguous_match`, `field_absent`,
`state_unsafe`, `state_unreadable`, `invalid_request`, `too_large`, `internal`. Class: local. It
restarts the idle timer when answered `ok`.

### 6.15 `item-totp`

Returns the current TOTP code of one item. The agent decrypts the secret, parses it
(`bitwarden-contracts.md` section 18) and computes the code from its own wall clock. The request
carries no time, so a peer can only get the current code, and the secret never leaves the agent.

```json
{"id": 16, "type": "item-totp", "selector": {"item": "example-unique", "default_match": 0}}
{"id": 16, "ok": {"outcome": "code", "code": "MTIzNDU2", "period": 30, "remaining_secs": 17,
  "skipped": {"items": 0, "folders": 0, "uris": 0}}}
```

- `selector`, and optionally `candidates` and `fuzzy` (6.13).
- `code` is base64 of the code's characters (leading zeros kept; five Steam characters for
  `steam://`). `period` is in seconds; `remaining_secs` is `period - (unix_seconds mod period)`,
  from `period` down to 1.
- An item with no TOTP secret is `field_absent`. A secret in a form `tyr` does not support, or of
  an unsupported cipherstring type, is `totp_unsupported`. One that cannot be decrypted is
  `internal`, detail `item_undecryptable`; so is a wall clock before the UNIX epoch (no detail).

Errors: `locked`, `not_logged_in`, `not_synced`, `no_match`, `ambiguous_match`, `field_absent`,
`totp_unsupported`, `state_unsafe`, `state_unreadable`, `invalid_request`, `too_large`,
`internal`. Class: local. It restarts the idle timer when a code was computed.

### 6.16 `folder-list`

Lists the folders. Chunked.

```json
{"id": 17, "type": "folder-list"}
{"id": 17, "ok": {"final": true, "folders": [{"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3b01", "name": "ZXhhbXBsZQ=="}], "skipped": 0}}
```

`folders` in the order of `cli-surface.md` section 3.11, `name` in base64. `skipped` is the number
of folders whose name could not be decrypted. When there is at least one folder and none could be
decrypted it is `internal`, detail `undecryptable`.

Errors: `locked`, `not_logged_in`, `not_synced`, `state_unsafe`, `state_unreadable`,
`invalid_request`, `too_large`, `internal`. Class: local. It restarts the idle timer when answered
`ok`.

### 6.17 The write requests, in common

D3 of #44. Eight requests change the vault on the server. The CLI sends the fields and the secrets;
the agent selects, applies the refusals, encrypts, sends the request and updates the cache
(`cli-surface.md` sections 3.18 to 3.26, `local-state.md` section 7, `bitwarden-contracts.md`
section 21). The generator stays in the CLI: `--generate` arrives as an ordinary `password`.

**Check, prompt, write** (P3 of #192 as corrected with S3 of #193). Every write is two requests of
the same `type`:

1. **The check**: the request with `"check": true`, the selector and the non-secret fields, and no
   secret and no stamp. The agent runs every step that needs no secret (the state, the session,
   the cache, the key when the write needs it, the selection, the refusals, the validation of the
   fields) and answers `{"stamp": "<account stamp>", "id": "<uuid>"}` (`id` only for a write
   that selects) or the error. It sends nothing to the server, changes nothing, takes no queue and
   never answers `state_busy`.
2. The CLI asks the secrets, if any.
3. **The write**: the request without `check`, with the same fields, the secrets and `stamp`. The
   agent keeps nothing from the check: it checks the stamp, then resolves the selector and the
   refusals again against the cache as it now is.

- A write request whose `stamp` is missing, not a string or stale is `not_logged_in`, detail
  `account_changed`, with nothing sent (S3). A write therefore always follows a check, also one
  that asks no secret: the check is what gives the stamp.
- A secret in a check request is `invalid_request`.
- **Order of a write in the agent**: the state; the session and the stamp; the cache
  (`not_synced`); the key, for a write that needs it (`locked`); its place in the queue of the
  profile (`state_busy` after 45 seconds, [section 8.3](#83-concurrency-inside-the-agent)); the
  stamp, the selector and the refusals again; the encryption; the request to the server; the
  cache update. The key is asked for at each use (`TM-MEM-14`): a lock before the encryption is
  `locked`, and a lock after it does not stop the write.
- **Which writes need the key**: `item-create`, `item-edit`, `item-repair`, `folder-create` and
  `folder-rename` always; `item-delete`, `item-restore` and `folder-delete` only when a name has to
  be decrypted (`cli-surface.md` section 3.18).

**What a selection adds.** The check of a write that selects an item also answers `skipped`, as
6.12 does, when its selection ran; the CLI writes the warnings from it. A `no_match` or an
`ambiguous_match` of a **folder** selector carries the detail `folder`, so that the CLI words the
message and reads `candidates` as folder IDs.

**Answer of a write**: an object with the fields of its section and `cache`: `updated`, or `stale`
when the server accepted the write and the cache update or the follow-up sync then failed (the
CLI exits 0 with the warning of `cli-surface.md` section 8).

**Errors of every write**: `locked`, `not_logged_in`, `not_synced`, `session_expired`,
`server_unreachable`, `rate_limited`, `write_rejected` (with `synced`, a boolean: whether the sync
that follows a rejection succeeded), `outcome_unknown`, `state_busy`, `state_unsafe`,
`state_unreadable`, `usage` (a field the model refuses, detail naming the rule),
`invalid_request`, `too_large`, `internal`; and those of its section. The classification of the
server's answers is `cli-surface.md` section 8, by status and structure.

Class: local for a check, network for a write. A write restarts the idle timer when it used the
key and was answered `ok`; a check when it decrypted something and was answered `ok`.

### 6.18 `item-create`

```json
{"id": 18, "type": "item-create", "check": true, "name": "example-site", "username": "alice",
 "uris": [{"uri": "https://example.test", "match": null}], "folder": null}
{"id": 18, "ok": {"stamp": "ZXhhbXBsZS1zdGFtcA"}}
{"id": 19, "type": "item-create", "stamp": "ZXhhbXBsZS1zdGFtcA", "name": "example-site",
 "username": "alice", "uris": [{"uri": "https://example.test", "match": null}], "folder": null,
 "password": "ZXhhbXBsZS12YWx1ZQ==", "totp": null, "notes": null}
{"id": 19, "ok": {"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a05", "cache": "updated"}}
```

- `name`: a plain string, required, not empty. `username`: a plain string or `null`. `uris`: an
  array, possibly empty, of `{"uri": <string>, "match": <0 to 3, 5, or null>}`. `folder`: a folder
  selector (an ID or a name) or `null`.
- `password`, `totp`, `notes`: base64 or `null` (6.2). An empty value is `usage`. The agent parses
  the TOTP secret before it encrypts it and answers `totp_unsupported` for one it refuses, with
  nothing sent; the CLI has trimmed it and never parses it.
- The agent makes the item key, encrypts every field under it and builds the body of
  `cli-surface.md` section 3.20.
- Answer: `id`, a plain string, or `null` when the server accepted the create with an answer `tyr`
  could not read.

Own errors: `no_match` and `ambiguous_match` (the folder; `candidates` are folder IDs),
`totp_unsupported`.

### 6.19 `item-edit`

```json
{"id": 20, "type": "item-edit", "stamp": "ZXhhbXBsZS1zdGFtcA",
 "selector": {"item": "example-site", "default_match": 0},
 "set": {"username": "bob", "add_uris": [], "password": "ZXhhbXBsZS12YWx1ZQ=="},
 "clear": ["notes"]}
{"id": 20, "ok": {"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a05", "changed": true, "cache": "updated"}}
```

- `selector` (6.13, without `id`, `candidates` or `fuzzy`).
- `set`: an object with any of `name`, `username`, `folder` (plain strings), `add_uris` (as `uris`
  in 6.18) and, in the write request only, `password`, `totp`, `notes` (base64). An absent key
  leaves the field alone.
- `clear`: an array of `username`, `password`, `totp`, `notes`, `folder`, `uris`. A field in both
  `set` and `clear` is `usage`, except `uris` with `add_uris`, which replaces the list. No edit at
  all is `usage`.
- In the check request the CLI names the secrets it is going to send in `secrets`, an array of
  `password`, `totp`, `notes`, so that "no edit at all" and the refusals are decided before a
  prompt.
- **The password comparison** runs in the agent (`cli-surface.md` section 3.19): it decrypts the
  stored password, compares in constant time, zeroizes it, and either leaves the password, its
  history and its revision date untouched (equal) or moves the old cipherstring into the history
  (different, or cleared). The dates are the agent's clock. Nothing of the old password crosses
  the socket.
- Answer: `id` and `changed`; `changed` is `false` when the only edit was a password equal to the
  stored one, no stored URI lacked a checksum, and nothing was sent. `unverified_uris`, a number
  present only when above zero: the stored URIs left as they are because their checksum is wrong or
  they cannot be decrypted (`cli-surface.md` section 3.19).

Own errors: `no_match`, `ambiguous_match` (the item, or the folder of `set.folder`),
`totp_unsupported`, `organization_item`, `not_a_login`, `unreadable_format`, `read_only_format`,
`item_trashed`, `unsupported_encryption`.

### 6.20 `item-delete`

```json
{"id": 21, "type": "item-delete", "stamp": "ZXhhbXBsZS1zdGFtcA", "permanent": false,
 "selector": {"item": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a05", "default_match": 0}}
{"id": 21, "ok": {"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a05", "permanent": false, "cache": "updated"}}
```

`selector` as in 6.19; `permanent`: a boolean (absent is `false`). With `permanent` a URL as
`item` and a non-null `uri` are `usage`. Answer: `id` and `permanent`.

Own errors: `no_match`, `ambiguous_match`, `organization_item`, `not_a_login`, `item_trashed`.

### 6.21 `item-restore`

```json
{"id": 22, "type": "item-restore", "stamp": "ZXhhbXBsZS1zdGFtcA", "id_of_item": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a05"}
{"id": 22, "ok": {"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a05", "cache": "updated"}}
```

`id_of_item`: a plain string, a UUID (the request's own `id` is taken). It never needs the key.
Answer: `id`.

Own errors: `no_match`, `organization_item`, `not_a_login`, `item_not_trashed`.

### 6.22 The folder writes

```json
{"id": 23, "type": "folder-create", "stamp": "ZXhhbXBsZS1zdGFtcA", "name": "example-folder"}
{"id": 23, "ok": {"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3b02", "cache": "updated"}}
{"id": 24, "type": "folder-rename", "stamp": "ZXhhbXBsZS1zdGFtcA", "folder": "example-folder", "new_name": "example-renamed"}
{"id": 24, "ok": {"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3b02", "cache": "updated"}}
{"id": 25, "type": "folder-delete", "stamp": "ZXhhbXBsZS1zdGFtcA", "folder": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3b02"}
{"id": 25, "ok": {"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3b02", "cache": "updated"}}
```

- `name`, `new_name`: plain strings, not empty (`usage`). `folder`: the folder selector of
  `cli-surface.md` section 3.18, an ID or an exact name.
- `folder-create` answers `id`, `null` for an unreadable `2xx`; the two others answer the `id` of
  the folder.

Own errors: `folder_exists` (`folder-create`, `folder-rename`); `no_match` and `ambiguous_match`
with folder IDs as `candidates` (`folder-rename`, `folder-delete`).

### 6.23 The dialogues, in one place

What the agent keeps between two requests of one command is always **nothing**: no pending
sign-in, no selection, no prompt state. What ties the steps together is the account stamp and, on
the CLI side, its own zeroizing buffers. A CLI that disappears at any step leaves nothing behind
in the agent.

| Dialogue | Requests | Between them |
| :-- | :-- | :-- |
| Sign-in with a second factor | `sign-in` with `check`; `sign-in`; `sign-in` with the code | the CLI holds the master password while the code is typed; the agent holds nothing (6.7) |
| `vault unlock` | `status`; `unlock`, up to 3 times | the stamp of `status`; a wrong password asks again (`cli-surface.md` section 5) |
| A read on a locked vault | the read (`locked`, with the stamp); `unlock`, up to 3 times; the read again | the stamp of the `locked` error. A second `locked` is exit 4, with no second prompt |
| The picker | the read with `candidates: true`; the read with `selector.id` | the menu; no lock is held, and a vault that locked meanwhile answers `locked` |
| A write | the check (and, on `locked`, the unlock dialogue and the check again); the write | the item secrets are asked here; the stamp of the check |

A wrong master password at `unlock` costs one KDF run and changes nothing. The stamp makes a
prompt that spanned a sign-out, or a sign-out and a sign-in to another account, end as
`not_logged_in` with the password not tried and nothing sent (`local-state.md` section 6).

### 6.24 The requests of protocol 1

D9 of #44, `TM-SOCK-10`. The key-service requests leave the socket; a protocol 2 agent answers
each with `unsupported` once the story that removes it has landed
([section 9](#9-the-move-story-by-story)).

| Request of protocol 1 | What replaces it |
| :-- | :-- |
| `unlock` with `kdf`, `email` and `protected_key` | `unlock` with the password and the stamp (6.9): the agent reads the session itself |
| `password-hash` | nothing on the socket: the hash is computed inside `sign-in` (6.7) and never crosses |
| `decrypt` | the answers of `item-list`, `item-get`, `folder-list` and the selection of the writes (6.12 to 6.22): only items of the account, only what a command prints |
| `match-uri` | the `uri` filter of `item-list` and the selector (6.12, 6.13), with `default_match` |
| `open-blob` | nothing on the socket: the agent opens a blob cipher while it answers a read (6.12 to 6.15) |
| `totp` | `item-totp` (6.15): by selector, not by a cipherstring the caller supplies |
| `encrypt` | the write requests (6.18 to 6.22): the agent encrypts what it then sends to the server |
| `encrypt-compare` (`same_as`) | the password comparison inside `item-edit` (6.19) |
| `status`, `lock`, `hello` | kept, with the fields of 6.3, 6.4 and 6.10 |
| the reserved `account` field | `profile` (6.1) |

### 6.25 `item-repair`

```json
{"id": 30, "type": "item-repair", "check": true, "selector": {"default_match": 0}, "dry_run": false}
{"id": 30, "ok": {"stamp": "ZXhhbXBsZS1zdGFtcA"}}
{"id": 31, "type": "item-repair", "stamp": "ZXhhbXBsZS1zdGFtcA",
 "selector": {"default_match": 0}, "dry_run": false}
{"id": 31, "ok": {"id": null, "cache": "updated", "repair": {"dry_run": false, "items": [
  {"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a05", "missing": 2, "unverified": 0,
   "result": "repaired"}]}}}
```

- `selector` (6.13, without `id`, `candidates` or `fuzzy`; `item` is optional): the values that
  keep items, all of which are repaired (`cli-surface.md` section 3.28). `dry_run`: a boolean
  (absent is `false`).
- A write as in 6.17: it takes the queue of the profile for the whole run, which sends one update
  per affected item. The client waits up to an hour for the answer.
- Answer: `repair` with `dry_run`, `items` (`id`; `missing` and `unverified`, numbers; `result`)
  and `stopped`, the error code that ended the run early, absent when it did not. A run that
  stopped, or whose updates were refused, is still an `ok` answer: the report is what happened, and
  the CLI turns it into the exit status.

Own errors: `no_match` (a value keeps no item), `ambiguous_match` (the folder).

### 6.26 `stop`

Added in `v0.5.0`, announced as the capability `stop` in `hello`; the protocol stays `2`. It has no
`profile` and no field. The supervisor answers it alone, with `ok` and an empty payload (it is not
relayed), then exits as on `SIGTERM`: every worker gets `SIGTERM`, nothing is waited for
(`TM-MEM-5`, `TM-MEM-14`), the public socket file is removed unless it was inherited, and the exit
status is 0. An agent without the capability answers `unsupported`. A same-user process could
already kill the agent (`TM-ACTOR-5`).

### 6.27 The SSH requests (`v0.6.0`)

Designed in #322 (`cli-surface.md` section 3.32). They are added requests, so the protocol stays
`2`; an older agent answers `unsupported`. Byte values are base64 (6.2). The key material of
`ssh-import` and its passphrase are secrets of section 6.2.

```json
{"id": 40, "type": "ssh-list"}
{"id": 40, "ok": {"final": true, "unsupported": 0, "items": [
  {"id": "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a06", "name": "ZXhhbXBsZQ==", "folder": null,
   "type": "ed25519", "public_key": "c3NoLWVkMjU1MTkgQUFBQQ==",
   "fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}}
{"id": 41, "type": "ssh-public-key", "selector": {"item": "example-key", "default_match": 0}}
{"id": 42, "type": "ssh-generate", "check": true, "name": "ZXhhbXBsZQ==", "algorithm": "ed25519"}
{"id": 43, "type": "ssh-import", "stamp": "ZXhhbXBsZS1zdGFtcA", "name": "ZXhhbXBsZQ==",
 "key": "c3ludGhldGljIGtleQ==", "passphrase": null}
```

- `ssh-list`: `name` and `folder` filters as `item-list`; chunked (4.1). `unsupported` counts the
  SSH key items left out.
- `ssh-public-key`: `selector` (6.13) over SSH key items only; answers `id`, `public_key` and
  `fingerprint`. A key of an unsupported type is `key_unsupported`.
- `ssh-generate` (`algorithm` `ed25519` or `rsa`) and `ssh-import` are writes (6.17): `check`, then
  the request with the `stamp`, an optional `folder`, and the answer of `item-create`.
- `ssh-import` with an encrypted key and no `passphrase` answers `passphrase_required` and sends
  nothing; the CLI asks and sends the request again. A wrong one is `wrong_passphrase`.
- `item-get` (6.14) gains the fields `private_key`, `public_key` and `fingerprint`, and answers
  `type` and, for an SSH key item, `ssh_key`; `item-list` rows gain `type`. `item-edit`,
  `item-delete` and `item-restore` accept SSH key items.

## 7. Error codes

An error is `{"code": <string>, "message": <string>}` with, for some codes, more fields. Codes are
stable strings. The message is for the agent's log and for a person who reads the socket; it may
change and never contains SECRET or PRIVATE data (`TM-LEAK-1`, `TM-LEAK-2`).

**The CLI classifies by `code` and `detail`, never by the message text**, and prints its own
wording (`cli-surface.md` section 8). The codes of a use-case request are the `code` strings of
the CLI's error document, so the mapping is the identity except for the rows marked below.

| Code | Meaning | More fields |
| :-- | :-- | :-- |
| `invalid_request` | Malformed, missing fields, wrong types, bad base64, or sent before `hello`. A bug of the peer: the CLI reports `internal` | |
| `unsupported` | A request the agent does not implement; a stored KDF or key type it does not support. The CLI reports `agent_version_mismatch` for the first (exit 12) and `unsupported` for the second | |
| `too_large` | The request line, or one entry of the answer, exceeded the line limit; the connection is closed. The CLI reports `internal` | |
| `internal` | Unexpected agent failure, or a vault or an item that cannot be decrypted | `detail`: `undecryptable`, `item_undecryptable`, or absent |
| `locked` | The request needs the user key and the profile is locked. The CLI prompts and unlocks, or reports `vault_locked` | `stamp` |
| `usage` | A field the model refuses, or a missing server or email | `detail` |
| `not_logged_in` | No session; or a stale or missing stamp | `detail`: `account_changed`, or absent |
| `ambiguous_match` | Several matches | `candidates`: the IDs, at least two; `skipped` |
| `no_match` | No match | `detail`: `id_not_cached` when the selector had the shape of an ID that the cache does not hold (the CLI adds the hint to sync); `skipped` |
| `server_unreachable` | The server could not be reached or understood | `detail`: `network`, `certificate` or `not_understood` |
| `write_rejected` | The server refused the write | `synced`: a boolean |
| `outcome_unknown` | A write was sent and its outcome is not known | `detail`: `signed_out` when a sign-out interrupted it (8.3), or absent |
| `passphrase_required`, `wrong_passphrase`, `key_unsupported` (`v0.6.0`) | `ssh-import` (6.27); `key_unsupported` also `ssh-public-key`. The CLI turns `passphrase_required` into a prompt or `prompt_required` | |
| `already_logged_in`, `wrong_password`, `wrong_totp_code`, `unsupported_two_factor`, `client_version_refused`, `session_expired`, `rate_limited`, `sync_failed`, `not_synced`, `field_absent`, `totp_unsupported`, `state_busy`, `state_unsafe`, `state_unreadable`, `organization_item`, `not_a_login`, `unreadable_format`, `read_only_format`, `item_trashed`, `item_not_trashed`, `unsupported_encryption`, `folder_exists` | As the `code` of the same name in `cli-surface.md` section 8 | |

- A `detail` is a stable string from a closed list per code; a CLI that meets one it does not
  know uses the message of the code without a detail.
- The codes the CLI raises alone never cross the socket: `prompt_required`, `cancelled`,
  `agent_unavailable`, `agent_version_mismatch`, `vault_locked`, `config_unsafe`,
  `config_invalid`, `pinentry_unsafe`, `pinentry_failed`.
- One exception from `v0.5.0`: `agent_version_mismatch` also crosses the socket, sent by a supervisor
  for a profile whose worker is of another build (11.3). It is an added value, so the protocol
  stays `2`; the CLI reports it as it does its own (exit 12).
- Every request can return `invalid_request`, `too_large` and `internal`. The codes of each are
  listed in section 6.

## 8. Lifecycle

### 8.1 Start, discovery, exit

- **Start.** The agent is started explicitly, by the user, by a service unit or by a connection to
  the socket of one. The CLI spawns it for `tyr agent start` and `restart` only (`cli-surface.md`
  section 3.31). At start it hardens
  itself, reads `config.toml` once (`TM-DISK-10`;
  `cli-surface.md` sections 4 and 13), takes the state directory (`local-state.md` section 6) and
  loads every profile it finds. Every profile starts locked; one with a session starts its
  background work at once (D5 of #44).
- **The socket file.** It appears at the path only once the agent listens on it: the agent binds
  and listens under a temporary name in the same directory, then renames it, replacing nothing.
  A filesystem that cannot do that rename stops the start. A file left by a killed agent is
  there and refuses connections (**Stale socket**), so the file alone does not say that an agent
  runs.
- **Discovery.** The CLI computes the socket path with the rule in section 3 and connects. There
  is no registry and no discovery beyond the path.
- **Absent agent.** If no agent answers (connection refused, no such file, a failed safety check,
  no answer within the bound of 8.2, or a closed connection), the CLI fails with exit 11; for a
  write that the agent already had, see 8.2. From `v0.4.0` that is every command that touches an
  account (D13 of #44).
- **Stale socket.** On start, the agent probes an existing socket file. A live agent answers, so
  the new agent refuses to start. A dead file is replaced. A CLI that finds a dead file treats it
  as an absent agent.
- **Version mismatch.** Section 5: exit 12 on either side.
- **Agent exit or crash.** The keys and the tokens in memory are lost (`TM-MEM-5`); exit never
  waits for a network or a disk operation (`TM-MEM-14`), so a sync or a write in flight is
  abandoned, and a write already sent may have been applied. The sessions and the caches stay on
  disk: the next agent starts with every profile locked and signed in.

**Socket activation** (`v0.5.0`). systemd passes the listening socket by the `LISTEN_FDS` rule
([`sd_listen_fds(3)`](https://www.freedesktop.org/software/systemd/man/latest/sd_listen_fds.html)):
`LISTEN_PID` is the agent's process id, `LISTEN_FDS` the count, the first descriptor is 3. launchd
hands it over by name through
[`launch_activate_socket(3)`](https://keith.github.io/xcode-man-pages/launch_activate_socket.3.html)
(the `Sockets` entry `Listeners` of the plist). The agent takes one socket and only one. It uses it
only when it is a listening UNIX stream socket, bound to the path it computes (section 3), in a
directory that passes `TM-SOCK-1` and `TM-SOCK-6`, its file a socket owned by the user with mode
`0600`. Anything else, two sockets included, is `tyr-agent: the socket passed to tyr-agent cannot be
used`, exit 1, before the state `lock` and the migration. With an inherited socket the agent does
not probe, create, replace or remove the socket file: the service manager owns it. The private
`<socket>.d/` stays the agent's. `LISTEN_PID`, `LISTEN_PIDFDID`, `LISTEN_FDS` and `LISTEN_FDNAMES`
are not passed to workers, and the descriptor is close-on-exec.

From `v0.5.0` these rules hold for the supervisor, and a worker's life is section 11. The start,
in order: the supervisor hardens itself, reads `config.toml` once, checks that the worker program
may be started (11.4), takes the state directory, moves
the files of `default` if they are still in the old place (`local-state.md` section 8.1), looks
for the profiles, removes stale private sockets and binds one for each, starts the workers, and
serves the public socket. A connection made before a worker accepts waits in the backlog, so no
step waits for a worker to be ready. A stale private socket is replaced; the supervisor owns the
path, so nothing waits on the file. On exit the supervisor sends `SIGTERM` to every worker and
does not wait for them; however it dies, its workers end (11.4).

### 8.2 Time bounds

A request that makes the agent use the network cannot be answered within the 2 seconds of
protocol 1. Decided in #192 (P8): **the agent enforces the bound of each request and always
answers with a real outcome; the CLI's own deadline sits above it as a safety net.**

In the agent:

| What | Bound |
| :-- | :-- |
| One request to the server | 30 seconds and 64 MiB (`TM-NET-7`) |
| A sync or a write waiting behind another of its profile | 45 seconds, then `state_busy` (S7 of #193) |
| A sync | at most 4 requests to the server (a token refresh, `/sync`, and once more each after a `401`): 120 seconds |
| A write | at most 3 requests (the write, and a refresh and the write again after a `401`) and one follow-up sync where `local-state.md` section 7 asks for one: 210 seconds |
| A sign-in | its turn at the KDF, the prelogin, the grant and the first sync |
| A KDF run | one at a time for the whole agent; a second waits its turn |

From `v0.5.0` the last row holds across processes. The supervisor creates an empty file `kdf`, mode
`0600`, in the private directory of [section 11.2](#112-the-private-sockets), and opens it once per
worker, so that each has an open file description of its own. A worker takes an exclusive `flock(2)`
on its descriptor for the length of one derivation, on a blocking thread, holding none of its other
locks, and releases it after. The kernel releases it when the worker dies. A `flock` that fails
answers `internal`: no derivation runs without the turn. The supervisor is not in
that path, and `lock`, the idle timer and exit never take it (`TM-MEM-14`). Peak memory stays that
of one derivation
([`agent-per-account.md`](agent-per-account.md) section 9 measures it).

The supervisor's own bounds:

| What | Bound |
| :-- | :-- |
| A worker's answer to `lock` | 1 second, then the worker is killed (6.10) |
| A worker's answer to `profiles` | 1 second, then `internal` (6.6) |
| A worker's answer to `sign-out` with `all` | 25 seconds, then `internal` for its profile (6.8) |

In the CLI, by the class each request names:

| Class | Requests | The CLI waits |
| :-- | :-- | :-- |
| connect | the connection itself | 2 seconds |
| quick | `hello`, `status`, `account`, `profiles`, `lock` | 2 seconds |
| local | `sign-out`, the reads, every check | 30 seconds |
| KDF | `unlock` | 60 seconds |
| network | `sign-in`, `sync`, every write | 300 seconds |

- The deadline of a chunked answer restarts at each line received.
- **What the person sees** (P8). The CLI prints nothing for 5 seconds. When a request of the
  network class is still unanswered then, it writes one line, `waiting for the server...`, to
  stderr, once per command, and only when stderr is a terminal and `--json` is absent. Nothing is
  printed on a pipe, and nothing for the other classes.
- **A CLI that gave up**, or lost the connection (its deadline passed, the agent exited, the
  person pressed Ctrl-C):
  - after it had sent a **write** request (not a check): it cannot know whether the write reached
    the server, so it reports `outcome_unknown`, exit 21;
  - in every other case: `agent_unavailable`, exit 11. A sync or a sign-in is safe to run again.
- **The agent does not stop for a CLI that is gone.** A use case that has started runs to its
  end: a write that was sent is completed and its cache update is made, a sync replaces the
  cache, a sign-in leaves the profile signed in. The outcome is logged as a code and dropped. A
  request still waiting in the queue when its connection closes is removed without starting. The
  agent notices a closed connection only between requests and when it writes.

### 8.3 Concurrency inside the agent

In step with `local-state.md` section 6 (#193, S1, S7, S8, S11), which owns the mechanism: per
profile, a queue and an account epoch. This section says what a peer observes. Profiles never
wait for each other (M4), except at the KDF.
From `v0.5.0` each profile's queue and epoch live in its worker, so this holds between processes.

- **Only syncs and writes queue** (S1, S7). Per profile they run one at a time, each across its
  own requests to the server, in the order they arrived. One that has not started 45 seconds
  after it arrived is answered `state_busy`: it changed nothing and can be sent again unchanged.
  Nothing else ever answers `state_busy`.

- **A `sync` while a sync runs** joins it and gets its result (6.11). The time already waited
  counts: the joiner cannot wait longer than that run.

- **A `sync` while a write runs**, **a write while a sync runs**, and **two writes**: the second
  waits in the queue. The first sync that starts for a group of waiting `sync` requests serves
  all of them.

- **The background sync** uses the same queue. A tick that finds a sync running or queued for its
  profile is dropped (that run is the sync), and one that cannot start within 45 seconds counts
  as skipped, not as a failure. So there are never two syncs of one profile at once, and a cache
  update is never lost.

- **Reads never queue** (S11): a read sees the cache before a sync or a write, or after it.
  `status`, `account`, `profiles`, every check, `lock`, `unlock`, `sign-in` and `sign-out` never
  queue either.

- **A sign-out during a sync or a write** (S1, S8; P13 of #192 as corrected). The sign-out is
  answered at once. The work in flight belongs to an account epoch that has ended: it sends
  nothing more to the server and commits nothing to the cache. Its own CLI gets:

  | The interrupted request | Answer |
  | :-- | :-- |
  | a `sync`, wherever it was | `not_logged_in` |
  | a write still queued, or not yet sent to the server | `not_logged_in`: nothing was sent |
  | a write whose request was sent and is unanswered, or was answered and not yet committed | `outcome_unknown`, detail `signed_out`: the server may hold the change, and no cache is left to show it |
  | a `sign-in` whose first sync was interrupted | `not_logged_in` |

  A sign-in that follows starts a new epoch; nothing of the old one can write into it.

- **A lock, or the idle timeout, during a read or a write** (`TM-MEM-14`). The key is gone at
  once. A use case in flight gets `locked` at its next use of the key and answers `locked`
  (exit 4, with no second prompt); a write that had finished encrypting goes on and completes. A
  sync is not affected: it uses no key.

- **Two `sign-in` at once** for one profile: the second finds the session and answers
  `already_logged_in`. **An `unlock` during a `sign-out`**: the stamp check makes it
  `not_logged_in` (6.9).

- **A token refresh** is single-flight per profile (S10): a write and a sync never refresh at the
  same time.

### 8.4 The idle timer

`TM-MEM-2`. Each profile has its own timer and its own timeout (`agent.idle_timeout`,
`cli-surface.md` section 13; default 15 minutes).

- It starts on a successful `unlock` (also a re-unlock) and on a `sign-in` that ended `signed_in`.
- **It restarts on a successful use of the key by a request**: `item-list`, `item-get`,
  `item-totp` and `folder-list` answered `ok` (the final line), a candidates answer included; a
  write answered `ok` that decrypted or encrypted something; a check answered `ok` that decrypted
  something. A request that failed, and one that used no key (`item-restore`, a delete by ID),
  does not restart it.
- **It never restarts on**: `hello`, `status`, `account`, `profiles`, `sync`, `lock`, `sign-out`,
  a failed `unlock`, and anything the agent does on its own. The background sync and the
  notification connection use no key and never keep a profile unlocked.
- The agent checks the deadline before every request that reads the lock state, `status`
  included, and also locks at the deadline when no request arrives. On expiry it drops the key
  and the profile stays signed in, with its background work.

Because the timer restarts on use, a script that keeps reading keeps the profile unlocked
indefinitely.

## 9. The move, story by story

This section is the record of how the move was delivered; its interim rules hold in no release.
`main` worked after every story and no release was cut between them (D10 of #44), so the protocol
was `2` from the first one and stayed `2` (P9 of #192). What the socket carried after each:

| Story | Adds | Removes | Still served from protocol 1, as the Git history at `v0.3.0` defines them |
| :-- | :-- | :-- | :-- |
| #194, the account commands and the sync | protocol `2` in `hello`, the empty capability list; `status` (6.4), `account`, `sign-in`, `sign-out`, `unlock` (6.9), `lock` (6.10), `sync`; `profile` accepted as absent or `default` only; the error codes of section 7 for these | `password-hash`; `unlock` in its old form; the capability names | `decrypt`, `match-uri`, `open-blob`, `totp`, `encrypt` with `same_as`: the read and write commands still run in the CLI and call them |
| #195, the reads | `item-list`, `item-get`, `item-totp`, `folder-list`, chunked answers, the candidates | `totp` | `decrypt`, `match-uri`, `open-blob` and `encrypt` with `same_as`, for the writes, which still select and encrypt through the CLI: `item edit` and `item delete` match URIs and open blob ciphers as they select |
| #197, the periodic sync | the live values of `background_sync` in `status` | nothing | as after #195 |
| #196, the writes | the seven write requests with `check` | `decrypt`, `match-uri`, `open-blob`, `encrypt` with `same_as`: the last of protocol 1 | nothing. `TM-SOCK-10` holds |
| #198, the notification sync | the live values of `notifications` in `status` | nothing | nothing |
| the story of #66 | `profile` with any name, `profiles`, `all` on `lock` and `sign-out` | the refusal of a profile other than `default` | nothing |

- **The interim requests** kept their protocol 1 definition unchanged (fields, answers, errors,
  the 2 second bound, the per-item errors) and were not announced as capabilities: a protocol 2
  agent of the story served them and the CLI of the same story called them. A removed request is
  answered `unsupported`.
- From #194 `status` carried every field of 6.4; until #197 `background_sync.state` was `off`
  with both times `null`, and until #198 `notifications` was `off`.
- Until #196 the CLI still opened the cache for the commands that had not moved, and the agent
  and the CLI serialised through the state lock of `v0.3.0` (S6 of #193). An unlock in that
  interval was the request of 6.9: the CLI took the stamp from `status`.
- The order of the stories was #194, #195, #197, #196 (S6 of #193), then #198.

**Not part of `v0.4.0`** (recorded, not designed): event lines pushed by the agent to a
connection. Protocol 1 planned them as objects without a request `id`; nothing in `v0.4.0`
subscribes to anything, no line without an `id` is ever sent, and their shape stays unspecified
until a consumer exists (#67). Chunked answers (4.1) are not events: every line answers a request
and carries its `id`. Also not part of it: a reload of the configuration, and the CLI starting
the agent, which `v0.5.0` added for `tyr agent` only (#59, section 8.1).

Later: `v0.6.0` puts the SSH agent protocol on its own separate socket (`TM-SSH-1`); the tyr
socket carries only tyr's protocol. The SSH agent protocol is specified in RFC 9987, which uses its
own framing and would not mix with JSON lines. Its sockets and keys are in
[`ssh-agent-contract.md`](ssh-agent-contract.md).

## 10. Risks and references

Risks (`threat-model.md` section 6 mirrors them):

- **The master password crosses the socket** on `sign-in` and `unlock`, and from `v0.4.0` so do
  the TOTP code of the second factor, the item secrets of a write and every decrypted value a
  command prints. Their protection rests entirely on the socket rules of `TM-SOCK-1` to
  `TM-SOCK-9`.
- **A same-user process can ask whatever the CLI can** (`TM-ACTOR-5`, `TM-ACTOR-6`). Of an
  unlocked profile: list the items, read every field and the TOTP code of any item, and create,
  edit, delete and purge on the server. Of a locked one: the status, the account, the list of
  profiles, a sync (which makes the agent use the network), a sign-out, and any number of unlock
  attempts at one KDF run each. With no session: a sign-in to an account of its choice. It can no
  longer have a ciphertext of its choice decrypted, a plaintext encrypted, a value compared with
  a ciphertext, a URI matched against patterns of its choice, or a password hash computed
  (`TM-SOCK-10`).
- **`item-totp`** hands the current code of any item to such a process while the profile is
  unlocked, as `totp` did. The code depends on the agent's wall clock: a wrong system clock gives
  wrong codes with no error.
- **Check then write is not atomic.** The cache can change between the check and the write; the
  write resolves again and may then answer `no_match`, `ambiguous_match` or a refusal after the
  secrets were typed.
- **A joined sync can be older than the command** (P4): `tyr vault sync` that joins a run may
  return without a change made a moment before on another device.
- **A sign-out during a write** can leave a change on the server that no cache shows
  (`outcome_unknown`).
- **Chunked answers** end the rule "one request, one answer line": every client of the socket
  must read `final`.
- **One version on both ends** (D9): an agent left running across an upgrade serves nothing until
  it is restarted.
- **Several profiles in one agent** (#66): each profile has a worker of its own, but every process
  runs as the same user, so this is not a boundary without a sandbox (`threat-model.md` section
  3).

References:

- Epic #44 (D1 to D13), #191 (R1 to R7), #192 (P1 to P16), #193 (S1 to S11), #66 (M1 to M11).
- `docs/architecture/threat-model.md`: `TM-SOCK-1` to `TM-SOCK-10`, `TM-MEM-1` to `TM-MEM-5`,
  `TM-MEM-12`, `TM-MEM-14`, `TM-MEM-15`, `TM-LEAK-1`, `TM-LEAK-2`, `TM-LEAK-6`, `TM-NET-7`,
  `TM-DISK-9`, `TM-DISK-10`.
- `docs/architecture/cli-surface.md`, `local-state.md`, `crate-layout.md` sections 3 to 5,
  `bitwarden-contracts.md` sections 7 to 10, 18, 19, 21 and 22.
- `unix(7)`, Linux manual page, for UNIX stream sockets.
- XDG Base Directory Specification, for `XDG_RUNTIME_DIR`.
- RFC 4648, The Base16, Base32, and Base64 Data Encodings.
- RFC 6238, TOTP: Time-Based One-Time Password Algorithm, and RFC 4226, HOTP.
- RFC 8259, The JavaScript Object Notation (JSON) Data Interchange Format.
- JSON Lines (<https://jsonlines.org>) and NDJSON conventions.
- RFC 9987, Secure Shell (SSH) Agent Protocol; see [`ssh-agent-contract.md`](ssh-agent-contract.md).

## 11. The supervisor and the private link (`v0.5.0`)

Designed in #237, after the decision of [`agent-per-account.md`](agent-per-account.md) (#233).
The **supervisor** is the process on the public socket; a **worker** is the process of one
profile. It is what runs from `v0.5.0`; [section 11.8](#118-delivery) says which story brought
what. Protocol `2` on the public socket is
unchanged: one client connection may name different profiles, as today.

### 11.1 The relay

The supervisor reads each request line into a zeroizing buffer and reads from it what it needs to
route and to answer: `type`, `profile` and `all` (and the `id` it echoes when it answers itself).
It forwards the line unchanged to the worker of that profile. Answer lines come back unchanged;
it reads only what tells it that an answer has ended (`error`, or `final`).

Master passwords, TOTP codes, item secrets and decrypted answers therefore **pass through the
supervisor's memory**: `TM-MEM-12` and `TM-SOCK-7` bind it as they bind a worker, the line
buffers included. It keeps none of them after the line is forwarded and never parses a secret
field. It has no network and no TLS. Passing the client connection to the worker was not chosen:
the supervisor would still have to read the first line, and a connection would be tied to one
profile, which protocol `2` does not say.

The supervisor answers by itself:

- `hello`;
- a line that is too long, not JSON or not a valid request, by the rules of sections 4 and 5;
- `profiles` (6.6), and `lock` and `sign-out` with `"all": true` (6.10, 6.8), by asking the workers;
- every request that names a profile with no worker (11.5).

### 11.2 The private sockets

The private link is an **inherited listener**. For each worker the supervisor binds and listens
on a socket file and passes the listening descriptor to the worker, which never binds.

- The files are in a **private directory** beside the public socket and named after it,
  `<socket file name>.d/`, which also holds the `kdf` file (8.2). So two agents whose sockets share
  a directory share nothing. The directory is mode `0700` and each file `0600`. `TM-SOCK-1`,
  `TM-SOCK-2` and `TM-SOCK-4` to `TM-SOCK-6` apply to the sockets; `TM-SOCK-3` applies in the
  worker.
- A private path is longer than the public one by `.d/` and one digit. A public socket path close
  to the `sun_path` limit can therefore be bound while its private ones cannot: the start then
  fails with an error that says the socket path is too long, and serves nothing.
- A file is named by a number from 0 to 7, not by the profile, so that the length of the path does
  not depend on the profile's name (the `sun_path` limit; macOS temporary directories are long).
- A stale file is removed first (`TM-SOCK-5`). The supervisor owns the path, so nothing waits for
  a file to appear.
- The supervisor opens **one private connection per client connection and profile**. The worker's
  accept loop and its in-order answers stay as they are, and a `lock` never queues behind a slow
  request of the same client.
- There is no start race: a connection made before the worker accepts waits in the backlog.

A process of the same user can connect to a private socket directly, past the supervisor
(`threat-model.md` section 3, accepted). A variant without paths is the spike #259.

### 11.3 The private link

It is protocol `2`, opened with `hello`. The supervisor compares the build version string of the
worker's answer with its own. **A worker of another build is refused**: it is stopped and not
started again, and every request for its profile answers `agent_version_mismatch` (exit 12, stop
the agent and start it again) until the agent is restarted. Workers already running keep serving.
A `lock` of that profile still answers `ok`: a profile with no worker holds no key. After an
upgrade replaced the files, an old supervisor would otherwise run a new worker, a combination
nothing tests.

The link has one direction: a worker never asks the supervisor for anything.

### 11.4 What a worker is given, and how it ends

**The program** is the file `tyr-agent-worker` in the directory of the supervisor's own
executable, symbolic links resolved. No `PATH` search, environment variable, configuration key or
flag chooses it. **The supervisor checks it once at its own start** and refuses to start, exit 1,
when it is missing or fails the rule below, before it takes the state `lock` or moves a file: an
install with no worker changes nothing. Before every start of a worker the supervisor checks it
again as `TM-ACTOR-8` checks the
pinentry: a regular executable file owned by the user or by root with no group or other write
bit, in a directory owned by the user or by root with no group or other write bit. Otherwise it
starts nothing, the profile answers `internal`, and one `warn` line says so: a file replaced
while the agent runs. Packages install both binaries in one directory.

**Arguments**: the profile name and the resolved settings of that profile (the idle timeout, the
sync and notification switches and timings), all PUBLIC. They are a private interface: not in any
`--help` a person is pointed to, and not stable. **Environment**: inherited unchanged.
**Descriptors**: the listener, the lifeline, its own open description of the `kdf` file (8.2) and
stderr; stdin is the null device. Only the supervisor reads `config.toml`, once, at start, with
exit 16 as today; a worker opens no configuration file, so a worker restarted later cannot take
an edited or broken file, and "no reload" (D7 of #44) holds for every profile.

**The interface** (#238). The command line is, every flag required and none with a default:

```text
tyr-agent-worker --profile <name> --listen-fd <n> --lifeline-fd <n> --kdf-fd <n>
  --supervisor-pid <pid> --idle-timeout-ms <ms>
  --sync-interval-ms <ms> --sync-retry-min-ms <ms> --sync-retry-max-ms <ms>
  --periodic-sync | --no-periodic-sync
  --notifications --debounce-ms <ms> --min-gap-ms <ms>
      --notify-retry-min-ms <ms> --notify-retry-max-ms <ms>
  | --no-notifications
```

A descriptor keeps the number it had in the supervisor, which leaves it close-on-exec there and
lets only the child being started inherit it (`tyr_hardening::pass_descriptors`). The worker takes
the three once, refuses a number at or below stderr or given twice, one that is not open and one
that is close-on-exec (it was not inherited), and marks each close-on-exec
(`tyr_hardening::adopt_descriptors`). The supervisor passes one end of the pipe only: the worker's
copy of the write end would keep the lifeline open for ever. A usage error exits 2 and any other
start failure 1.

**What a worker answers.** It serves its one profile with no discovery, one key slot and no
`lock`. A request that names another profile, no name counting as `default`, is answered
`internal`, reads nothing and logs one `warn` line: the supervisor routes by name, so it is a
defect or a direct connection. `hello`, `profiles` and `lock` or `sign-out` with `all` name no
profile and are answered for the worker's own. It removes no socket file.

**SSH sockets** (`v0.6.0`, `ssh-agent-contract.md` section 8). The command line gains, for a
profile with `agent.ssh.enabled`, `--ssh-listen-fd <n> --ssh-config-fd <n>`, and else `--no-ssh`.
The listener is inherited like the private one. The second descriptor is a pipe that holds the
`confirm` selectors, `background_dialog` and the `pinentry` program and arguments of the profile;
the worker reads it to the end, up to 64 KiB, before it serves. They are not arguments because
folder names and program paths are PRIVATE and arguments can be read by other users. The worker
starts no child process but the pinentry (`TM-LEAK-5`).

**No worker outlives the supervisor.** The kernel does not kill the children of a process that
dies; without this they would be adopted by `init`.

- Each worker inherits the read end of a pipe whose write end only the supervisor holds. The
  kernel closes it however the supervisor dies, and the worker exits at once on end-of-file,
  zeroizing as on `SIGTERM` (`TM-MEM-5`, `TM-MEM-14`). The same on Linux and macOS.
- On Linux the worker also asks for `SIGKILL` at its parent's death (`PR_SET_PDEATHSIG`, then a
  check that its parent is still the supervisor), which covers a hung worker that would not read
  the pipe. The call lives in `tyr-hardening`. The signal follows the **thread** that started the
  child ([`prctl(2)`](https://man7.org/linux/man-pages/man2/prctl.2.html)), so the supervisor
  starts workers from a thread that lives as long as it does.
- macOS has no such signal. The worker makes the same check of its parent when it starts, and
  does not start when the parent is not the supervisor.
- **Recorded limit**: on macOS a hung worker can outlive a supervisor that was killed.
- On `SIGTERM` or `SIGINT` the supervisor sends `SIGTERM` to every worker and exits without
  waiting for them (`TM-MEM-14`).

### 11.5 The life of a worker

**One worker per existing profile, started when the supervisor starts.** A profile exists when
its `account.json` exists (`local-state.md` section 2.1); the supervisor looks at names and at
the existence of that file only and reads no state file. There are at most 8, chosen by the rule
of that section when more are on disk. Every worker starts locked; one with a session starts its
background work at once. A `sign-in` under a new name starts a worker for it (11.6).

**Any other request that names a profile with no worker** is answered by the supervisor with the
fixed answers of a profile that does not exist: `not_logged_in` where the request needs an
account, the logged-out `status` and `account`, `ok` for a `lock` of `default`, `not_logged_in`
for a `lock` of another name. The exception is a state error that the supervisor itself holds (a
defect above the profiles, or a failed migration, `local-state.md` section 8.2).

**A dead worker is started again at once, with backoff.** The supervisor logs one `warn` line,
`worker exited profile=<name>` with the exit status or the signal, and starts a new worker:
locked, signed in from disk, its background work running again, exactly what an agent restart is
for one account. A worker that dies again within a minute waits before its next start: 1 second,
doubling to 60 seconds. A request that arrives while it waits starts it immediately. The other
profiles notice nothing. A worker that cannot start (the program check, a hardening failure) is a
death under the same rule.

**A request in flight when its worker dies**: the supervisor closes that client connection. That
is what a command sees today when the agent dies, so section 8.2 applies unchanged: a write that
was sent reports `outcome_unknown` (exit 21), anything else `agent_unavailable` (exit 11). The
exit 11 text says that the agent is not running; running the command again works, since the
worker is back.

### 11.6 The cap of 8

**A place is reserved when a `sign-in` under a new name arrives**, before its worker is started.
A second sign-in of the same name shares the reservation and the worker; the worker's own commit
answers `already_logged_in` to the loser, as today. With 8 existing or reserved, a further new
name is refused at once with `usage`, detail `too_many_profiles`. When the sign-in ends, the
supervisor looks whether the profile's `account.json` now exists: if not, the reservation is
dropped and the worker stopped. The worker creates `profiles` and its own directory at its
sign-in commit, as today.

A sign-in of a new name runs to its end also when its client is gone (8.2): the supervisor keeps
the private connection until the worker has answered, and only then looks for `account.json`. A
request of that name in flight keeps the worker meanwhile. A `lock` of a name that is only
reserved is sent to its worker by that name, so that it answers `not_logged_in` until its
sign-in committed, and `ok` with the key dropped from then on.

One difference from today: when two new names race for the last place, the later arrival is
refused at once, even if the earlier one then fails. Checking at the worker's commit would need a
second direction on the private link.

### 11.7 Logs

A worker writes its own lines to the inherited stderr, one write per line, so lines do not mix
and a busy or hung supervisor never blocks a worker. Its logger puts `profile=<name>` on
**every** line, those that carry none today included (its `hardening:` line, a start failure), and
its panic hook writes one line with `profile=<name>` before the default panic message. The
supervisor's own lines (start, stop, the migration warning, `worker started` and
`worker exited`) carry `profile=<name>` when they are about one profile. The account event lines
of `cli-surface.md` section 4 are the worker's, unchanged.

### 11.8 Delivery

| Story | Brought |
| :-- | :-- |
| #238 | the binary `tyr-agent-worker`: one profile, `profiles/<name>/` only, an inherited listener, the lifeline and the Linux parent-death signal, the `kdf` descriptor, settings as arguments, `profile=<name>` on every line and the panic hook; no `lock`, no configuration file |
| #239 | the supervisor: 11.1, 11.2, the build check of 11.3, 11.4 to 11.7, 6.6, 6.8 and 6.10 as split, the migration of `default` |
| #240 | the supervisor became `tyr-agent`, the one-agent code was removed and `tyr-agent-worker` ships beside it |

Starting and stopping commands, units and socket activation are described in `cli-surface.md`
section 3.31 and section 8.1.
