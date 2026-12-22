# CLI-to-agent IPC contract

## 1. Purpose, scope, and status

This document defines the contract between the `tyr` CLI and the minimal `tyr-agent` that ships in
`v0.1.0`. It is written before the agent exists. It contains no code; the examples use synthetic
values only, and nothing is copied from `bitwarden/clients`, `bitwarden/sdk-internal`, or
`vaultwarden`.

Status: proposed, protocol version `1`.

In scope for `v0.1.0`:

- Transport, framing, encoding, and versioning.
- The seven requests `hello`, `status`, `unlock`, `lock`, `password-hash`, `decrypt`, and `totp`
  (the last one a capability, section 5). `match-uri` (6.8, `v0.2.0`), `encrypt` (6.9, `v0.3.0`) and
  `encrypt-compare` (6.9, `v0.3.0`) were added later as capabilities.
- Error codes, agent lifecycle, and the split of work between CLI and agent.
- The extension path for `v0.4.0` and `v0.5.0`.

Out of scope for `v0.1.0`: background sync, notifications, the SSH agent, multi-account, any
transport other than a UNIX socket, and Windows. See [section 10](#10-open-points-and-references)
for the rules owned by other issues.

The agent follows the decisions of the parent epic (#1): it is minimal, and the user key is never
written to disk.

| Definition of Done line                  | Section                          |
| ---------------------------------------- | -------------------------------- |
| Transport, framing, versioning           | 3, 4, 5                          |
| Request and response set, errors         | 6, 7                             |
| Lifecycle: start, absent, stale, version | 8                                |
| Lock and timeout                         | 8                                |
| Split of responsibilities                | 2                                |
| Extension path for `v0.4.0` and `v0.5.0` | 9                                |

## 2. Responsibilities

The agent decrypts. The user key never crosses the socket and never exists in the CLI.

| Concern                                    | `v0.1.0` owner | From `v0.4.0` |
| ------------------------------------------ | -------------- | ------------- |
| Prompting, rendering                       | CLI            | CLI           |
| Login and token handling                   | CLI            | agent         |
| Sync                                       | CLI            | agent         |
| Opening a blob cipher                      | agent          | agent         |
| Reading and writing the encrypted cache    | CLI            | agent         |
| Computing the TOTP code from its secret    | agent          | agent         |
| Every KDF run                              | agent          | agent         |
| Unwrapping and holding the user key        | agent          | agent         |
| Decrypting cipherstrings                   | agent          | agent         |
| The lock timer                             | agent          | agent         |

In `v0.1.0` the agent has no network access and no disk access. The agent computes the TOTP code
from the item's encrypted TOTP secret (`totp`, section 6.7) and the CLI receives the code only: the
seed never leaves the agent, and the CLI never links `tyr-crypto` (`TM-CRYPTO-3`).

Planned shift: in `v0.4.0` sync, tokens, and the cache move into the agent and the CLI stops doing
them. This is a committed change, not merely a possibility; `v0.1.0` stays simple. Epic #1 does not
record this shift yet.

## 3. Transport

The transport is a UNIX stream socket (see `unix(7)`).

Socket path rule, computed identically by the agent and the CLI:

1. If `TYR_AGENT_SOCK` is set and non-empty, use its value as the full socket path.
2. Otherwise, if `XDG_RUNTIME_DIR` is set, use `$XDG_RUNTIME_DIR/tyr/agent.sock` (see the XDG Base
   Directory Specification).
3. Otherwise, use `<temp dir>/tyr-<uid>/agent.sock`, where `<temp dir>` is the system temporary
   directory (`std::env::temp_dir()`) and `<uid>` is the numeric user id.

An empty `XDG_RUNTIME_DIR` counts as unset, as does an empty `TYR_AGENT_SOCK`.

Whichever step supplies the path, the socket's parent directory must be a real directory (not a
symbolic link), owned by the user, with mode exactly `0700` (`TM-SOCK-1`, `TM-SOCK-6`). The agent
creates the last level when it is missing and refuses to start otherwise. The CLI applies the same
rule and also requires the socket file to be a socket owned by the user before it connects
(`TM-SOCK-9`); if the check fails it does not connect and treats the agent as absent.

Socket and directory permissions, and peer credential checks, are owned by the threat model (#6).
This document assumes that only the intended user can connect.

One agent holds one account. A second account means a second agent on another socket, selected
through `TYR_AGENT_SOCK`.

## 4. Framing and encoding

- Newline-delimited JSON (the JSON Lines / NDJSON convention): one UTF-8 JSON object per line, in
  both directions. JSON follows RFC 8259.
- The maximum line length is 1 MiB (1,048,576 bytes), newline included. Reason: the largest expected
  message is a `decrypt` batch, and 1 MiB holds thousands of cipherstrings while bounding the
  agent's memory per connection. A longer line is answered with `too_large` and the connection is
  closed. The CLI splits large batches into several requests (an `encrypt` batch too: 6.9). The same
  limit binds an answer: see 6.6.
- Every request is an object with `id` (a string or integer chosen by the CLI) and `type` (the
  request name). The response echoes the same `id`.
- Responses are objects with `id` and either `ok` (an object) or `error` (an object with `code` and
  `message`).
- Requests on one connection are answered in order. The agent serves several connections at once.
- Receivers ignore unknown fields. Senders never rely on a receiver acting on them.
- A line that is not valid JSON, or not an object, is answered with `invalid_request` (with `id`
  `null` when none could be read), and the connection stays open. So is a request whose `id` is
  missing or is neither a string nor an integer (`id` `null`), and one whose `type` is missing or
  is not a string (the `id` is echoed).
- The reader is bounded: it never buffers more than the line limit. A line over the limit is
  answered with `too_large` (`id` `null`) and the connection is closed without reading the rest.

## 5. Versioning

Each connection opens with a `hello` exchange before any other request. A non-`hello` request
before it is answered with `invalid_request`. `hello` needs an integer `protocol`, otherwise it is
`invalid_request`. A second `hello` on the same connection is answered again by the same rules.
After `hello`, a well-formed request whose `type` the agent does not implement (any unknown name)
is answered with `unsupported` and the connection stays open.

- The protocol version is one integer. This document defines version `1`. - The `hello` response
  carries the agent's protocol version, its build version string, and a capability list (strings). -
  If the protocol versions differ, the CLI stops with an error telling the user to restart the
  agent. The agent also closes the connection after answering `hello` with a mismatch. - Additive
  changes are new capabilities and ignored unknown fields, with no version bump. The version is
  bumped only for a change that would break an existing receiver. - Capabilities in `v0.1.0`: none
  are required. `totp` (section 6.7), `uri-match` (section 6.8), `encrypt` and `encrypt-compare`
  (section 6.9) and `blob` (section 6.10) are announced by an agent that serves them; an agent built
  before one answers it with `unsupported` and announces no such capability, so a client reads the
  list to tell the two apart before sending. Later capabilities (for example `sync`, `events`,
  `account`) are announced here.

## 6. Requests and responses

All examples use synthetic values. Binary values are base64 (RFC 4648, standard alphabet). The
shape of a successful response is `{"id": ..., "ok": {...}}`.

### 6.1 `hello`

Carries the CLI protocol version. Returns the agent protocol version, build version, and
capabilities.

```json
{"id": 1, "type": "hello", "protocol": 1}
{"id": 1, "ok": {"protocol": 1, "build": "0.1.0", "capabilities": ["totp", "uri-match", "encrypt", "encrypt-compare", "blob"]}}
```

Errors: `invalid_request`.

### 6.2 `status`

Carries nothing. Returns whether the agent is locked and the configured idle timeout in seconds.

```json
{"id": 2, "type": "status"}
{"id": 2, "ok": {"state": "locked", "idle_timeout_secs": 900}}
```

`state` is `locked` or `unlocked`. The value `900` is the default of 15 minutes. `status` does not
restart the idle timer.

Errors: `invalid_request`.

### 6.3 `unlock`

Carries the master password, the KDF, the account email, and the protected user key. The agent
runs the KDF, unwraps the user key, and holds it in memory (`bitwarden-contracts.md` sections
10.1 and 10.4).

- `password`: standard padded base64 of the master password's UTF-8 bytes. It is never a plain
  JSON string: base64 needs no JSON escape, so no copy of the password escapes the buffers that
  both ends wipe (`TM-MEM-12`, `TM-SOCK-7`).
- `kdf`: `{"kind": "pbkdf2", "params": {"iterations": N}}` or
  `{"kind": "argon2id", "params": {"iterations": N, "memory_mib": N, "parallelism": N}}`. Each
  number is a JSON integer that fits an unsigned 32-bit integer.
- `email`: the account email as a plain JSON string. It replaces the salt: the agent trims and
  lowercases it and builds the salt itself (`bitwarden-contracts.md` section 10.1).
- `protected_key`: the protected user key, a cipherstring as a plain JSON string.

```json
{"id": 3, "type": "unlock", "password": "ZXhhbXBsZS1wYXNzd29yZA==",
 "kdf": {"kind": "pbkdf2", "params": {"iterations": 600000}},
 "email": "user@example.com",
 "protected_key": "2.example-iv|example-ciphertext|example-mac"}
{"id": 3, "ok": {}}
```

(Request lines are shown wrapped here; on the wire each is one line. The protected key above is a
placeholder, not a valid cipherstring.)

`unlock` while unlocked replaces the held key only after the new one verified. A failed `unlock`
changes nothing: the agent keeps the old key and the old deadline. A successful one starts the
idle timer.

Every check that needs no key (the KDF kind and bounds, the protected key syntax and type) runs
before any derivation.

| Case                                                                                  | Code              |
| ------------------------------------------------------------------------------------- | ----------------- |
| MAC mismatch on the protected key                                                     | `wrong_password`  |
| Unknown `kdf.kind`                                                                    | `unsupported`     |
| A KDF parameter outside the floor or ceiling of `bitwarden-contracts.md` section 12   | `unsupported`; the message names the parameter and the bound |
| Protected key of a type other than 2 (unsupported or unknown)                         | `unsupported`     |
| Missing field, wrong JSON type, number not a `u32`, bad base64, malformed protected key, or a protected key whose MAC verifies but is not a 64-byte key | `invalid_request` |
| The KDF failed at run time, or the worker panicked                                    | `internal`        |

Errors: `wrong_password`, `invalid_request`, `unsupported`, `too_large`, `internal`.

### 6.4 `lock`

Carries nothing. The agent drops the keys and stays running in the locked state. It succeeds also
when already locked.

```json
{"id": 4, "type": "lock"}
{"id": 4, "ok": {}}
```

Errors: `invalid_request`, `internal`.

### 6.5 `password-hash`

Carries `password`, `kdf` and `email`, defined as in 6.3, with the same KDF errors. Returns the
master password hash used for login (`bitwarden-contracts.md` section 10.3). It is stateless and
works while locked; it does not unlock and does not restart the idle timer. On login the KDF
therefore runs twice: once for the hash, once for `unlock`.

```json
{"id": 5, "type": "password-hash", "password": "ZXhhbXBsZS1wYXNzd29yZA==",
 "kdf": {"kind": "argon2id", "params": {"iterations": 3, "memory_mib": 64, "parallelism": 4}},
 "email": "user@example.com"}
{"id": 5, "ok": {"hash": "ZXhhbXBsZS1oYXNo"}}
```

Errors: `invalid_request`, `unsupported`, `too_large`, `internal`.

### 6.6 `decrypt`

Carries a batch of groups. Each group has a list of cipherstrings and an optional wrapped item key.
`item_key` and every entry of `items` are cipherstrings as plain JSON strings. When `item_key` is
present and not `null`, the agent unwraps it with the user key and decrypts the group's
cipherstrings with it; absent or `null` means the user key. `groups: []` and `items: []` are valid.

Returns one result per cipherstring, in request order: `value` (base64 of the plaintext bytes; the
agent does not check UTF-8) or `error` (an object with `code` and `message`). A per-item failure
does not fail the batch.

```json
{"id": 6, "type": "decrypt", "groups": [
  {"item_key": null, "items": ["2.example-iv|example-ciphertext|example-mac", "not-a-cipherstring"]}]}
{"id": 6, "ok": {"groups": [
  {"results": [{"value": "ZXhhbXBsZQ=="},
               {"error": {"code": "invalid_request", "message": "malformed cipherstring"}}]}]}}
```

Per-item errors carry fixed messages:

| Failure                          | Code              | Message                         |
| -------------------------------- | ----------------- | ------------------------------- |
| Malformed cipherstring           | `invalid_request` | `malformed cipherstring`        |
| Unsupported type (0, 3 to 7)     | `unsupported`     | `unsupported cipherstring type` |
| Unknown type                     | `unsupported`     | `unknown cipherstring type`     |
| MAC mismatch                     | `invalid_request` | `MAC mismatch`                  |
| Invalid padding                  | `invalid_request` | `invalid padding`               |
| Unwrapped item key not 64 bytes  | `invalid_request` | `invalid key length`            |

When a group's `item_key` fails, every result of that group carries that error, with the message
prefixed `item key: `; other groups are unaffected.

The idle timer restarts only when at least one cipherstring of the request was decrypted and the
answer was sent as `ok`. An empty batch, or one whose items all failed, does not restart it. While
locked, the whole request fails with `locked`.

The 1 MiB limit binds the answer too. If the encoded answer would exceed it, the agent answers
that request with a request-level `too_large` (the `id` echoed, no partial results), closes the
connection, and does not restart the timer. Valid cipherstrings cannot trigger this, because a
decrypted value is never longer than its cipherstring.

Errors (request level): `locked`, `invalid_request`, `too_large`, `internal`. Per-item errors:
`invalid_request`, `unsupported`.

### 6.7 `totp`

Carries the item's TOTP cipherstring and returns its current one-time code. The agent decrypts the
secret as `decrypt` does (`item_key` present and not `null`: unwrap it with the user key and use it;
absent or `null`: the user key), parses it as `bitwarden-contracts.md` section 18 says, and
computes the code from its own wall clock. The seed never leaves the agent. The request carries no
time, so a peer can only ever get the current code.

```json
{"id": 7, "type": "totp", "item_key": null, "secret": "2.example-iv|example-ciphertext|example-mac"}
{"id": 7, "ok": {"code": "123456", "period": 30, "remaining_secs": 17}}
```

- `secret` is the item's TOTP cipherstring, a plain JSON string. A blob cipher (capability `blob`,
  6.10) has no such string: the request then has `blob` (the object of 6.10) instead. Exactly one
  of the two is present; both, neither, or a non-string `secret` is `invalid_request`. A blob that
  stores no secret is `invalid_request` with the fixed message `the item has no TOTP secret`; a
  blob that cannot be opened is the errors of 6.10. An agent without the capability ignores `blob`
  and so answers a missing `secret`, so the client reads the capability first.
- `code` is a string (leading zeros kept; five Steam characters for `steam://`). `period` is in
  seconds. `remaining_secs` is `period - (unix_seconds mod period)`, from `period` down to 1.
- Errors: `locked`; `invalid_request` with the fixed messages of the per-item table of 6.6
  (malformed cipherstring, MAC mismatch, invalid padding, invalid key length, and the `item key:`
  prefix) when the secret or its key cannot be decrypted; `unsupported` with `unsupported
  cipherstring type` or `unknown cipherstring type` as in 6.6, and with the fixed message
  `unsupported TOTP secret` when the decrypted secret is not one of the forms of
  `bitwarden-contracts.md` section 18; `too_large`; `internal` (also a wall clock before the UNIX
  epoch).
- The idle timer restarts only when a code was computed and the answer was sent as `ok`.
- Capability `totp`, no version bump (section 5): the protocol stays `1`, `hello` announces
  `"capabilities": ["totp"]`.
- The `code` of the answer is SECRET (`threat-model.md` section 7): never logged.
- The timeout is the ordinary 2 seconds.

### 6.8 `match-uri`

Carries a target URL and, per item, the item's wrapped key and its encrypted URIs with their match
rules (`bitwarden-contracts.md` section 19). Returns, per item, whether one of its URIs matches the
target. The agent decrypts each URI as `decrypt` does (`item_key` present and not `null`: unwrap
it with the user key and use it; absent or `null`: the user key) and applies the rule. No URI
leaves the agent.

```json
{"id": 8, "type": "match-uri", "target": "https://example.com/login", "default_match": 0,
 "groups": [{"item_key": null, "uris": [{"uri": "2.example-iv|example-ciphertext|example-mac", "match": null},
                                         {"uri": "2.example-iv|example-ciphertext|example-mac", "match": 3}]}]}
{"id": 8, "ok": {"groups": [{"matched": true, "unchecked": 0}]}}
```

- `target` is a plain JSON string: PRIVATE, never logged. A missing or non-string `target` is
  `invalid_request`.
- `default_match` is an integer from 0 to 3 or 5 (the numbers of `bitwarden-contracts.md` section
  19.1, never 4); any other value, and a missing or non-integer one, is `invalid_request`.
- `groups` is an array, possibly empty, one entry per item. `item_key` is a cipherstring or `null`
  (or absent); `uris` is an array, possibly empty, of objects with a string `uri` and a `match` that
  is `null` (or absent) or an integer. A blob cipher (capability `blob`, 6.10) has no URI
  cipherstrings: its group has `blob` (the object of 6.10) instead of `uris`; exactly one of the
  two is present. The agent opens the blob and applies the rule to its URIs; a blob that cannot be
  opened is `matched: false` with `unchecked: 1`, and the idle timer restarts for an opened blob.
  Any other type is `invalid_request`. An integer `match`
  outside 0 to 5 is valid; its URI never matches.
- The answer has one entry per group, in request order. `matched` is true when at least one URI of
  the group matches. `unchecked` counts the URIs of the group that could not be decrypted or are
  not UTF-8 (all of them, when the item key fails); such a URI does not match, and the others of
  the group are still checked. Nothing else is returned: no plaintext, no index of the URI.
- Errors: `locked`; `invalid_request`; `too_large` (the request line, or the answer, is over 1
  MiB, as in 6.6; the client splits the groups over several requests); `internal`. There is no
  per-URI error: a damaged URI is counted in `unchecked`.
- The idle timer restarts only when at least one URI was decrypted and the answer was sent as `ok`.
- Capability `uri-match`, no version bump (section 5): the protocol stays `1`, `hello` announces
  `"capabilities": ["totp", "uri-match"]`. An agent built before it answers `match-uri` with
  `unsupported`.
- The timeout is the ordinary 2 seconds.

### 6.9 `encrypt`

Carries a batch of groups of plaintext values and returns type 2 cipherstrings: the write
counterpart of `decrypt`. It lets the CLI create and change items without ever holding a key
(`bitwarden-contracts.md` section 6 for the cipherstring, `crate-layout.md` section 4 for the
split).

```json
{"id": 9, "type": "encrypt", "groups": [
  {"item_key": null, "new_item_key": true,
   "items": [{"value": "ZXhhbXBsZQ=="}, {"value": "ZXhhbXBsZS1zZWVk", "kind": "totp"}]},
  {"item_key": "2.example-iv|example-key|example-mac",
   "items": [{"value": "ZXhhbXBsZS1uZXc=", "same_as": "2.example-iv|example-old|example-mac"}]}]}
{"id": 9, "ok": {"groups": [
  {"item_key": "2.example-iv|example-ciphertext|example-mac",
   "results": [{"cipher": "2.example-iv|example-ciphertext|example-mac"},
               {"error": {"code": "unsupported", "message": "unsupported TOTP secret"}}]},
  {"results": [{"cipher": "2.example-iv|example-ciphertext|example-mac", "same": false}]}]}}
```

(Request lines are shown wrapped; on the wire each is one line. The cipherstrings are placeholders.)

**Request.**

- `groups` is an array; `groups: []` and `items: []` are valid.
- `item_key` is absent, `null` or a type 2 cipherstring (a plain JSON string): absent or `null`
  means the user key; otherwise the agent unwraps it with the user key and encrypts the group under
  it.
- `new_item_key` is optional (absent means `false`). With `true` the agent makes a fresh 64-byte
  item key, encrypts the group under it and returns it wrapped under the user key. `new_item_key:
  true` together with a non-null `item_key` is `invalid_request`.
- Every entry of `items` is an object with `value`, standard padded base64 of the plaintext bytes
  (never a plain JSON string, as for `password` in 6.3: `TM-MEM-12`; an empty value is valid), and
  an optional `kind`: absent, or `"totp"`. Any other `kind` is `invalid_request`. A missing field or
  a wrong JSON type is `invalid_request`.
- An entry may also carry `same_as`, a type 2 cipherstring (the **comparison**, below), under the
  capability `encrypt-compare`.

**Answer.**

- One entry per group, in request order. A group's `item_key` appears only when the agent made one
  (`new_item_key`), as the wrapped key (a type 2 cipherstring). `results` has one entry per item, in
  request order: `{"cipher": "<type 2 cipherstring>"}` or `{"error": {"code": .., "message": ..}}`.
  Every cipherstring is type 2.
- A `totp` entry is parsed as `bitwarden-contracts.md` section 18 says before it is encrypted. A
  failure answers that entry alone with the code `unsupported` and the fixed message `unsupported
  TOTP secret` (as `totp` does, 6.7) and no cipherstring; the other entries of the group and its
  wrapped key are answered as usual. The CLI sends nothing to the server when any entry failed.
- A group whose supplied `item_key` cannot be unwrapped fails every result of that group with the
  codes and fixed messages of the per-item table of 6.6, prefixed `item key: `; other groups are
  unaffected.
- While locked, the whole request fails with `locked`.
- A failure of the random source is `internal` (the request level).

**The comparison** (`same_as`, `same`; `v0.3.0`, #132, implemented by #138). `item edit` that sets a
password over a stored one needs to know whether they are equal without the CLI ever holding the
old one (password history, `cli-surface.md` section 3.19).

- An entry of a group may carry `"same_as": "<type 2 cipherstring>"`. The agent decrypts it under
  the group's key (the item key of the group, else the user key), compares the plaintext with the
  entry's own value in constant time, and adds `"same": true` or `"same": false` to that entry's
  result, beside `cipher`. The decrypted old value is zeroized at once, and `same_as` is never
  logged (`TM-LEAK-1`).
- A `same_as` that cannot be decrypted (a wrong MAC, bad padding, a wrong key) is `same: false`,
  not an error: the old value is then treated as different. One that is not a type 2 cipherstring
  (any other string, another type, not a string) is a request-level `invalid_request`.
  `same_as` together with `new_item_key: true` is `invalid_request`: a fresh key cannot have
  encrypted the old value.
- An entry without `same_as` has no `same` field. `same_as` on a `totp` entry is allowed and
  compares the secret as typed with the stored one; `item edit` does not use it for a TOTP secret.
- The comparison is the capability `encrypt-compare` (below). An agent without it ignores `same_as`
  (unknown fields are ignored, section 4) and would answer no `same`; the CLI therefore reads the
  capability first.

**Limits and timer.**

- The idle timer restarts only when at least one value was encrypted and the answer was sent as
  `ok`.
- The 1 MiB limit binds the request line and the answer. An answer over the limit is a request-level
  `too_large` (the `id` echoed, no partial results); the connection is closed and the timer is not
  restarted. Unlike `decrypt`, valid input can cause it, because a cipherstring is longer than its
  plaintext, so the CLI sizes its batches. A group that needs several requests asks for the new key
  in the first and passes it as `item_key` in the next ones.
- The timeout is the ordinary 2 seconds.

**Zeroization.** The agent zeroizes every plaintext it decoded and every key it made, after use; the
CLI zeroizes its own buffers of the values after sending (`TM-MEM-12`). Nothing of a request is
logged (`TM-LEAK-1`): a value is SECRET.

**Capability** `encrypt`, no version bump (section 5): the protocol stays `1`, `hello` announces
`"capabilities": ["totp", "uri-match", "encrypt"]`. An agent built before it answers `encrypt` with
`unsupported`; the CLI treats that as exit 12 with the usual message of `cli-surface.md` section 8
("the agent speaks another protocol version. Stop it and start it again").

**Capability** `encrypt-compare`, no version bump: the protocol stays `1`, `hello` announces
`"capabilities": ["totp", "uri-match", "encrypt", "encrypt-compare"]`. An agent built with `encrypt`
but not this one is exit 12 on an `item edit` that sets a password over a stored one, and nowhere
else: a create, a rename and every edit that sets no password need `encrypt` only. An agent that
announces `encrypt-compare` also announces `encrypt`.

Errors (request level): `locked`, `invalid_request`, `unsupported`, `too_large`, `internal`.
Per-item errors: `invalid_request`, `unsupported` (a TOTP secret, an item key).

### 6.10 `open-blob`

Opens blob ciphers (`bitwarden-contracts.md` section 22): the CLI never holds a key, so the agent
unwraps, decrypts and parses, and returns only what was asked. Capability `blob`, no version bump
(section 5); an agent built before it answers `open-blob` with `unsupported` and announces no
`blob`, so the client reads the list first (and says the agent speaks another version, exit 12).

```json
{"id": 10, "type": "open-blob", "items": [
  {"item_key": "2.example-iv|example-key|example-mac",
   "blob": {"wrapped_cek": "2.example-iv|example-ciphertext|example-mac", "envelope": "ZXhhbXBsZQ=="},
   "password": true, "uris": true, "notes": true}]}
{"id": 10, "ok": {"items": [
  {"name": "ZXhhbXBsZQ==", "username": "dXNlcg==", "has_password": true, "has_totp": true,
   "password": "cHc=", "uris": [{"uri": "aHR0cHM6Ly9leGFtcGxlLmNvbQ==", "match": null}],
   "notes": "bm90ZQ=="}]}}
```

(Lines are shown wrapped; on the wire each is one line.)

**Request.**

- `items` is an array, possibly empty, one entry per blob cipher.
- `item_key` is `null` (or absent, the user key) or a type 2 cipherstring, as in 6.6.
- `blob` is an object with the strings `wrapped_cek` and `envelope`, the two of the cipher's
  `data` (the CLI parses that JSON; the agent parses none of it).
- `password`, `uris` and `notes` are optional booleans (absent is `false`): which optional parts
  are wanted. Any other type, `null` included, is `invalid_request`.

**Answer.** One entry per item, in order: either `error` (an object as in 6.6) or an object with
`name` (base64), `username` (base64, absent when the blob has none), `has_password` and `has_totp`
(booleans), and only the parts asked for: `password` and `notes` (base64, absent when the blob has
none) and `uris` (an array, possibly empty, of `uri` in base64 and `match`, a number or `null`).
**The TOTP secret is never returned**, by any request.

**Errors.** A blob that cannot be opened fails alone, with these fixed messages:

| Failure | Code | Message |
| :-- | :-- | :-- |
| The item key or the `wrapped_cek` cannot be decrypted | as the table of 6.6 | that message, prefixed `item key:` or `wrapped key:` and a space |
| Not the structure of contracts 22.6 | `invalid_request` | `malformed blob` |
| An algorithm other than AES-256-GCM, a content version other than `"1"`, another item type | `unsupported` | `unsupported blob` |
| A header that does not fit the key, or a tag or padding that fails | `invalid_request` | `the blob could not be authenticated` |

Request-level errors: `locked`, `invalid_request`, `too_large`, `internal`.

**Limits and timer.** The 1 MiB limit binds the request line and the answer, as in 6.6; the client
packs items into requests of at most half a line, so that an answer fits, and a blob too large for
a line at all fails alone without being sent. The idle timer restarts only when at least one blob
was opened and the answer was sent as `ok`. The timeout is the ordinary 2 seconds.

**Zeroization.** The agent zeroizes the content-encryption key and every decrypted buffer after
use; the CLI zeroizes what it received (`TM-MEM-12`). Nothing of a request or an answer is logged
(`TM-LEAK-1`).

### 6.11 Reserved account field

No request has an account field in `v0.1.0`. An optional `account` field is reserved on every
request so multi-account can arrive as a capability (see section 9). Agents ignore it until that
capability exists.

## 7. Error codes

Error codes are stable strings. Error messages are for humans, may change, and never contain secret
material (the rule is owned by #6). Wording shown to the user is owned by #7.

| Code              | Meaning                                                              |
| ----------------- | -------------------------------------------------------------------- |
| `locked`          | The request needs the user key and the agent is locked.              |
| `wrong_password`  | The password did not verify against the protected user key.          |
| `invalid_request` | Malformed, missing fields, wrong types, or sent before `hello`.      |
| `unsupported`     | Valid request using something the agent does not implement.          |
| `too_large`       | The request line, or the answer to it, exceeded the maximum length; the connection is closed. |
| `internal`        | Unexpected agent failure.                                            |

Per-request codes are listed in section 6. Every request can return `too_large`, and every request
can return `invalid_request`.

## 8. Lifecycle

- **Start.** The agent is started explicitly, by the user or by a service unit they write. The CLI
  never spawns it. Shipped systemd or launchd units and socket activation are not part of
  `v0.1.0`. The agent starts locked.
- **Discovery.** The CLI computes the socket path with the rule in section 3 and connects. There is
  no registry and no discovery beyond the path.
- **Absent agent.** If no agent answers (connection refused, no such file, a failed safety check,
  no answer within the time below, or a closed connection), the CLI fails with a clear error. The
  CLI waits at most 2 seconds to connect and 2 seconds for each response, except for `unlock` and
  `password-hash`, where it waits 60 seconds because they run a KDF. A timeout is still "agent not
  answering". The agent runs one KDF at a time; a second `unlock` or `password-hash` waits its
  turn. The exit code and the way the user starts the agent are decided in #7.
- **Stale socket.** On start, the agent probes an existing socket file. A live agent answers, so
  the new agent refuses to start. A dead file is replaced. A CLI that finds a dead file treats it
  as an absent agent.
- **Version mismatch.** Described in section 5: the CLI stops with an error telling the user to
  restart the agent.
- **Explicit lock.** `lock` drops the keys immediately; the agent keeps running, locked.
- **Idle timeout.** The timer starts on a successful `unlock` (also a re-unlock) and restarts as
  6.6 and 6.7 say. `hello`, `status`, and `password-hash` do not restart it. The agent checks the
  deadline before every request that reads the lock state, `status` included, and also locks at
  the deadline when no request arrives. On expiry the agent drops the keys and keeps running in
  the locked state. The timeout is set when the agent starts (`--idle-timeout`, syntax in
  `cli-surface.md` section 4) and reported by `status`. Its default is 15 minutes.
- **Agent exit or crash.** The keys are lost. The next agent starts locked, and the CLI must
  `unlock` again.

Because the timer restarts on use, a script that keeps decrypting keeps the agent unlocked
indefinitely.

## 9. Extension path

- `v0.4.0`: sync requests are added as a capability. A connection can subscribe to pushed event
  lines: objects without a request `id`, which a receiver tells apart from responses by the missing
  `id`. The CLI-side sync path is removed, per the planned shift in section 2.
- `v0.5.0`: the SSH agent protocol lives on its own separate socket and the tyr socket carries only
  tyr's protocol. The SSH agent protocol is specified in the IETF draft
  `draft-ietf-sshm-ssh-agent` (formerly `draft-miller-ssh-agent`), which uses its own framing and
  would not mix with JSON lines.
- Multi-account: the reserved `account` field, announced as a capability.

None of these needs a protocol version bump, because each is a new capability or an ignored field.

## 10. Open points and references

Open points:

- Default idle timeout, socket and directory permissions, peer checks, zeroization, key lifetime,
  and the rule that error text carries no secrets: #6.
- Absent-agent exit code, how the user starts the agent, command names, and how the password and
  TOTP code are prompted: #7.
- Crate layout and where the protocol types live: #14.
- Maximum line length: 1 MiB proposed here; adjust only with a stated reason.

Risks:

- Explicit start only: every first use needs a manual step, so #7 must offer a way to start the
  agent and a clear error when it is absent.
- The master password crosses the socket on `unlock` and `password-hash`; its protection rests
  entirely on the socket rules of #6.
- `decrypt` is a general decryption service for any process allowed on the socket while unlocked.
- `encrypt` is the matching encryption service: any same-user process that can reach the socket
  while the agent is unlocked can encrypt under the unlocked user key (and ask for a wrapped item
  key). This is no wider than what that process can already do with `decrypt` (`TM-ACTOR-5`); it
  lets it produce ciphertext, not read any.
- `same_as` (`encrypt-compare`) tells a same-user process whether a value equals the plaintext of a
  cipherstring it holds. It can already read that plaintext with `decrypt`, so this is no wider
  (`TM-ACTOR-5`).
- `totp` hands the current code of any TOTP cipherstring to any process allowed on the socket while
  unlocked. This is no wider than `decrypt`, which already returns the seed.
- A new `tyr` against an agent started before `totp` existed finds no `totp` capability and must
  tell the user to restart the agent.
- The code depends on the agent's wall clock: a wrong system clock gives wrong codes with no error.

References:

- Epic #1 and issues #6, #7, #14, #15.
- `unix(7)`, Linux manual page, for UNIX stream sockets.
- XDG Base Directory Specification, for `XDG_RUNTIME_DIR`.
- RFC 6238, TOTP: Time-Based One-Time Password Algorithm, and RFC 4226, HOTP.
- RFC 8259, The JavaScript Object Notation (JSON) Data Interchange Format.
- JSON Lines (<https://jsonlines.org>) and NDJSON conventions.
- IETF `draft-ietf-sshm-ssh-agent`, SSH Agent Protocol.
