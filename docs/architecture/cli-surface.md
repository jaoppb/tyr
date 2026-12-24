# CLI surface

## 1. Purpose, scope, and status

This document defines the `tyr` command-line surface (written for `v0.1.0`, extended by later
milestones): the grammar, every command and
flag, the output formats, the exit codes, how the user starts `tyr-agent`, how secrets are
prompted for, and the scripted acceptance scenario. It contains no code; examples use synthetic
values only (`TM-LEAK-7`), and nothing is copied from `bitwarden/clients`, `vaultwarden`,
`bitwarden/sdk-internal`, or `rbw`.

Status: current through `v0.3.0`. The JSON output is a compatibility contract since `v0.1.0`
([section 7](#7-output)).

`tyr` makes no command-compatibility promise with `rbw` or the Bitwarden CLI. Nothing here
inherits a command shape from them; they are read only as behavioural contrast.

Companion files, all under `docs/architecture/`:

| File | Content |
| :-- | :-- |
| `cli-output.schema.json` | Normative JSON Schema (draft 2020-12) for every `--json` document |
| `cli-examples/*.json` | One synthetic example per command and one per exit code |
| `cli-input.schema.json` | Normative JSON Schema (draft 2020-12) for the `--stdin-json` document of `item create` and `item edit` (`v0.3.0`, section 3.19) |
| `cli-input-examples/*.json` | Valid synthetic examples of that document |
| `cli-acceptance.sh` | The acceptance scenario as a POSIX `sh` script |
| `local-state.md` | The state directory, the account, session and cache files that commands read and write, and the state lock (section 6) |
| `threat-model.md` | `TM-DISK-10`, the read rule of the configuration file ([section 13](#13-the-configuration-file)), and `TM-ACTOR-8`, how the pinentry program is resolved |
| `pinentry-protocol.md` | The pinentry program, its check, the Assuan dialogue and its outcomes (section 5) |

| Definition of Done line | Section |
| :-- | :-- |
| Command grammar and naming rule | 2 |
| `v0.1.0` command list with flags | 3 |
| Output formats and stdout/stderr rules | 7 |
| Exit codes and error behaviour for each case | 8, 9 |
| Master password and TOTP prompting | 5 |
| Scripted acceptance scenario | 10 |
| JSON Schema, one example per command and error class | 7 |
| How the user starts `tyr-agent`; absent agent and version mismatch | 4, 8 |
| The write commands of `v0.3.0` (#132): grammar, flags, check order, refusals, answers, cache | 2, 3.18 to 3.26, 5, 6, 7, 8, 9 |

Where this document decides something the issue did not state, the text says "decided here".

## 2. Grammar and the naming rule

Every command is `tyr <noun> <verb> [arguments] [flags]`. There are no bare top-level verbs and no
aliases. `gh` (`gh pr list`, `gh issue view`) is the precedent for the noun-verb shape.

Nouns in `v0.1.0`:

| Noun | What the user thinks about |
| :-- | :-- |
| `auth` | The server identity and the tokens: log in, log out, who am I |
| `vault` | The local key and the cache: lock, unlock, sync, state |
| `item` | A login item (`v0.3.0` adds `create`, `edit`, `delete` and `restore`, section 3.18) |
| `folder` | A folder (`v0.3.0` adds `create`, `rename` and `delete`) |
| `config` | The user-edited configuration file (added after `v0.1.0`, [section 13](#13-the-configuration-file)) |
| `password` | A generated password or passphrase (added in `v0.3.0`, [section 3.17](#317-tyr-password-generate)) |

Naming rule for later milestones:

- A new capability is a new verb on an existing noun (`item create`) or a new noun (`ssh`).
- An existing command is never renamed, and a noun is never reused for a different thing.
- Nouns are singular. Verbs are lower-case single words. Flags are long, `--kebab-case`. There are
  no single-letter flags, so POSIX Utility Conventions (Base Definitions, chapter 12) apply only
  to the long-option form: `--flag value` and `--flag=value`, with `--` ending options.
- Nouns describe what the user thinks about, not the process layout. `agent` is not a CLI noun in
  `v0.1.0`.

Binaries: `tyr` is the CLI and `tyr-agent` is the agent (`ipc-contract.md` section 2). Command
names are lower-case ASCII and stable once released.

Global flags on every `tyr` command: `--json`, `--no-prompt`, `--help`, `--version`.

Environment variables `tyr` reads: `TYR_AGENT_SOCK` (the socket path rule in `ipc-contract.md`
section 3, which also reads `XDG_RUNTIME_DIR`), `XDG_STATE_HOME` and `HOME` (the state directory
of `local-state.md`), `XDG_CONFIG_HOME` and `HOME` (the configuration file, [section
13](#13-the-configuration-file)), `TYR_LOG` (the log level: `error`, `warn`, `info`,
`debug` or `trace`; default `warn`; logs go to stderr only), `NO_COLOR`, and, only to pass them on
to a configured pinentry, `TERM`, `LC_ALL`, `LC_CTYPE`, `LC_MESSAGES` and `LANG`
([`pinentry-protocol.md`](pinentry-protocol.md)). No other variable
changes `tyr`'s behaviour. The only configuration file is the one of section 13; `tyr-agent` reads
none.

## 3. Command reference

Common to every command below: exit code 0 on success; the error exit codes in
[section 8](#8-errors); `--json` replaces human output with one JSON document
([section 7](#7-output)). "Needs the agent" means the command connects to `tyr-agent` and fails
with exit 11 or 12 when it cannot.

Check order for commands that need an account (decided here): usage (2), then the configuration
(16, [section 13](#13-the-configuration-file)), then not logged in (3),
then the cache (`not_synced`, 14, for the commands that read it), then agent unavailable or
mismatched (11, 12), then locked (4, or a prompt), then the operation's own errors. The local
state, the cache included, is read before any socket or network use. The write commands have their
own, longer order ([section 3.18](#318-the-write-commands-in-common)).

**The state lock** (`local-state.md` section 6, `TM-DISK-11`, `v0.3.0`). A command that changes the
account's state on disk or gives a key to the agent takes one exclusive advisory lock first
(`auth login`, `auth logout`, `vault sync`, every unlock, and the write commands), as the sections
below say; the pure readers and `vault lock` never take it. It is never held while a prompt is
open. A command that cannot take it within 45 seconds, printing nothing meanwhile, fails with
exit 18 (`state_busy`) having changed nothing, and can be run again unchanged. Exit 18 is therefore
possible in every command that takes the lock, and is listed with them.

| Command | Purpose | Flags and arguments |
| :-- | :-- | :-- |
| `tyr auth login` | Log in, unlock, and run the first sync | `--server <URL>`, `--email <ADDR>`, `--ca-file <PATH>`, `--password-stdin` |
| `tyr auth logout` | Lock, delete the refresh token and the cache; keep server, email, device identifier | none |
| `tyr auth status` | Show whether an account is logged in, with server and email | none |
| `tyr vault unlock` | Give the master password to the agent | `--password-stdin` |
| `tyr vault lock` | Drop the key in the agent | none |
| `tyr vault sync` | Fetch the vault and replace the cache | none |
| `tyr vault status` | Show agent reachability, locked or unlocked, idle timeout, last sync | none |
| `tyr item list` | List login items | `--folder <NAME or ID>`, `--name <NAME>`, `--uri <URL>`, `--trash` |
| `tyr item get <item>` | Show one item | `--field <FIELD>`, `--username <NAME>`, `--folder <NAME or ID>`, `--uri <URL>`, `--newline`, `--no-newline` |
| `tyr item totp <item>` | Print the item's current TOTP code | `--username <NAME>`, `--folder <NAME or ID>`, `--uri <URL>`, `--newline`, `--no-newline` |
| `tyr folder list` | List folders | none |
| `tyr folder create <name>` | Create a folder | none |
| `tyr folder rename <folder> <new-name>` | Rename a folder | none |
| `tyr folder delete <folder>` | Delete a folder; its items stay | none |
| `tyr item create` | Create a login item | `--name <NAME>`, `--username <NAME>`, `--uri <URL>`, `--folder <NAME or ID>`; `--password`, `--password-stdin`, `--generate`; `--totp`, `--totp-stdin`; `--notes`, `--notes-stdin`; `--stdin-json` |
| `tyr item edit <item>` | Change fields of a login item | the selectors of `item get`; `--set-name`, `--set-username`, `--set-folder`, `--add-uri`, `--clear-username`, `--clear-password`, `--clear-totp`, `--clear-notes`, `--clear-folder`, `--clear-uris`; the secret flags of `item create`; `--stdin-json` |
| `tyr item delete <item>` | Move a login item to the trash, or purge it | `--username <NAME>`, `--folder <NAME or ID>`, `--uri <URL>`, `--permanent` |
| `tyr item restore <id>` | Move an item out of the trash | none |
| `tyr item repair [<item>]` | Add the URI checksums stored items lack | `--username <NAME>`, `--folder <NAME or ID>`, `--uri <URL>`; `--all`, `--uri-checksums`; `--dry-run` |
| `tyr config list` | Every known key with its effective value and source | none |
| `tyr config get <key>` | The effective value of one key | none |
| `tyr config set <key> <value>` | Write one key to the configuration file | none |
| `tyr config unset <key>` | Remove one key from the configuration file | none |
| `tyr config path` | Print the path of the configuration file | none |
| `tyr password generate` | Print a generated password or passphrase | `--length <N>`, `--no-lowercase`, `--no-uppercase`, `--no-digits`, `--no-symbols`; `--passphrase`, `--words <N>`, `--separator <TEXT>`, `--capitalize`, `--include-digit`; `--newline`, `--no-newline` |
| `tyr-agent` | Run the agent in the foreground | `--idle-timeout <DURATION>` |

### 3.1 `tyr auth login`

Synopsis: `tyr auth login [--server <URL>] [--email <ADDR>] [--ca-file <PATH>] [--password-stdin]`.

- Ends with the account logged in, the vault unlocked, and the first sync done. It prompts for the
  master password once, and for the second-factor code when the server asks for one.
  The document is `{"logged_in": true, "state": "unlocked", "items": N, "folders": N,
  "synced_at": "..."}` and the human line is `logged in as <email>, 3 items, 1 folder`.
- Needs the agent: every KDF run happens there (`ipc-contract.md` section 2). An absent agent is
  exit 11 and the message names `tyr-agent` as the command to run.
- `--server` and `--email` are required on the first login. The server has no default, because
  `v0.1.0` supports vaultwarden only. Both are stored, and `TM-DISK-3` allows them as plaintext
  metadata. They are reused, so a login after `auth logout` needs neither flag.
- `--server` missing on the first login is exit 2. `--email` missing on the first login is
  prompted on the terminal, and exit 10 when no prompt is possible.
- Login while already logged in is exit 2 with code `already_logged_in` and a hint to run
  `tyr auth logout`.
- `--server` must be an `https` URL; `http` is accepted for `localhost`, `127.0.0.1` and `::1`
  only (`TM-NET-2`). Otherwise exit 2 with `--server must be an https URL (http is accepted for
  localhost only). Run: tyr auth login --help`.
- `--email` must be a plausible address, otherwise exit 2. No typed value is echoed.
- `--ca-file <PATH>` names a PEM file with at least one certificate to trust in addition to the
  bundled roots (`TM-NET-4`), for a server behind a private CA. The path is made absolute and
  stored with the account. A missing or unusable file is exit 2 with `--ca-file must be a PEM file
  with at least one certificate. Run: tyr auth login --help`; a later command that finds the stored
  file unusable reports the certificate error of [section 8](#8-errors).
- **Reuse.** The stored server, email and CA file are reused when the flag is absent. When the
  command line names a server, the CA file is exactly what the command line says (none if absent),
  so a new server never inherits the old one's CA; without `--server`, `--ca-file` replaces the
  stored one, and an absent flag keeps it.
- **Check order** after usage: the flags above are validated (exit 2); then the local state (an
  unsafe or unreadable state is exit 22; a session that exists is `already_logged_in`; no server from
  the flag or the state is exit 2 with `--server is required on the first login. Run: tyr auth login
  --help`); then the agent (exit 11 or 12, before any input is read and before any network use);
  then the sign-in, then the state lock, taken after the prompt and the server sign-in (below).
- **State lock.** Under it, `auth login` checks again that no session exists (`already_logged_in`
  otherwise, so two logins at once cannot overwrite each other) and holds it from before the key
  reaches the agent until `session.json` is written and the first sync has ended; that sync runs
  under this lock and never takes it a second time. When the 45 seconds pass without the lock, or
  the check fails, nothing was given to the agent and nothing is written: exit 18 or exit 2.
- The sign-in is all or nothing: nothing is written until the agent holds the key, and any failure
  before that leaves the disk as it was. The first sync comes after and can fail on its own. Any
  cache left from before the login is deleted first. A failed first sync **keeps the login**:
  the session stays written and the agent stays unlocked, with no second KDF run and no second
  TOTP code. stdout is empty, the error keeps the code of [section 8](#8-errors), and every exit 7
  case prints `logged in, but the first sync failed. Run: tyr vault sync` (`session_expired`
  keeps its message). Running `auth login` again is `already_logged_in`; run `tyr vault sync`.
- `--password-stdin` reads the master password from line 1 of stdin and, when the server asks for a
  second factor, the TOTP code from line 2 ([section 5](#5-prompting-and-non-interactive-use)).
  Under it nothing is ever asked on the terminal, so an email that is needed and not given is
  exit 10.
- Second factors other than TOTP fail with `unsupported_two_factor` (decided in #2).
- Exit codes: 2, 5, 7, 10, 11, 12, 17, 18, 22, 130, 1.
- JSON: `auth_login`.

```console
$ tyr auth login --server https://vault.example.test --email user@example.test
Master password:
Two-factor code:
logged in as user@example.test, 3 items, 1 folder
```

### 3.2 `tyr auth logout`

- Local only: no server call (whether the server is told is #15's question). It follows `TM-MEM-4`:
  lock, delete the refresh token file and the cached vault, drop the access token, keep the
  server URL, the email, and the device identifier.
- It does not need the agent to succeed (decided here): when no agent answers, no key is in memory
  and the local deletion still proceeds. When the agent answers, it is told to lock first.
- Logging out when not logged in is exit 3.
- Order (decided in #78, with the state lock of `v0.3.0`): read the state (no session is exit 3),
  then connect to the agent, then `lock`, then take the state lock (exit 18 after 45 seconds,
  nothing deleted, the disk as it was), then `lock` the agent again under it (the one that counts:
  an unlock that was waiting for the state lock cannot hand the key back after the logout, so a
  write in flight can never recreate a cache after a logout and no key of the account stays in the
  agent), then delete the cache, then delete the session file. The lock is held until the session
  is deleted.
  - No socket, connection refused, or a socket location that fails the safety check (with the
    same warning line as `vault status`): no key is in memory, so it continues without locking.
  - A protocol version mismatch is exit 12, and a timeout, a closed connection or a protocol error
    while connecting is exit 11 or 1; in all of these nothing is deleted.
  - A failed `lock` maps to its error and nothing is deleted, because the agent may still hold the
    key.
- The cache (`vault.json`) is deleted after the lock and before the session file, so the session
  file goes last: an error at any step stops there, nothing later is deleted, and the logout can be
  run again.
- Exit codes: 3, 11, 12, 18, 22, 1. JSON: `auth_logout`.

### 3.3 `tyr auth status`

- Reads local state only; no agent and no network. Prints whether an account is logged in, with
  the server and email. After `auth logout` it reports `logged_in` false and still shows the kept
  server and email; before the first login they are null.
- Exit 0 whenever it can read the local state. An unsafe or unreadable state (`local-state.md`
  section 5) is exit 22. JSON: `auth_status`.

### 3.4 `tyr vault unlock`

- Sends the master password to the agent, which runs the KDF and holds the user key. Prompts
  through the configured pinentry, else on the terminal, or reads line 1 of stdin under
  `--password-stdin`.
- It always asks and sends, also when the agent is already unlocked: the agent verifies the
  password, replaces the key and restarts the idle timer (`ipc-contract.md` section 6.3). A wrong
  password on an unlocked agent is exit 5 and the agent keeps the old key.
- Check order after usage: the local state (unsafe or unreadable is exit 22; no session, or an
  account without a session, is `not_logged_in`); then the agent (exit 11 or 12, before any input
  is read; an unsafe socket location prints the warning of section 3.7, then exit 11); then the
  password; then, for each attempt, the state lock and `unlock`, up to 3 attempts in total when a
  wrong password is asked again ([section 5](#5-prompting-and-non-interactive-use)). `tyr` never
  starts the agent.
- **State lock.** It is taken after the prompt, never while it is open, and held for the `unlock`
  request only; each attempt of the retry loop takes it anew. Under it the command reads the
  account and the session again and sends `unlock` only if the email, the KDF and the protected key
  are what it read before the prompt. Otherwise it is `not_logged_in` (exit 3) with the message
  `tyr: the account changed while the prompt was open. Run: tyr auth login`, and nothing reaches the
  agent. After the password was typed, an unlock may wait up to 45 seconds behind a write, with no
  output, and then fail with exit 18. This holds for the unlock of a read command too (sections
  3.8 to 3.11 and 5).
- It sends the password with the email, KDF parameters and protected key read from `account.json`
  and `session.json`: it works offline and writes nothing to disk.
- Exit codes: 2, 3, 5, 10, 11, 12, 17, 18, 22, 130, 1. JSON: `vault_unlock`.

### 3.5 `tyr vault lock`

- Drops the key in the agent (`TM-MEM-3`). It succeeds when already locked.
- Needs the agent: no agent is exit 11, unlike `auth logout`, because a lock that reported success
  without reaching an agent could hide a wrong `TYR_AGENT_SOCK`. An unsafe socket location prints
  the warning of section 3.7, then exit 11.
- It never reads the state directory, so it works logged out and with an unsafe or unreadable
  state: nothing on disk can prevent locking.
- Exit codes: 11, 12, 1. JSON: `vault_lock`.

### 3.6 `tyr vault sync`

- Fetches the vault and replaces the cache. It needs the network and the stored account, not the
  user key and not the agent (decided here: in `v0.1.0` the CLI does sync and holds the cache,
  `ipc-contract.md` section 2, and the cache is ciphertext).
- It refreshes the access token silently. A rejected refresh token is exit 6. A failed sync leaves
  the previous cache untouched.
- **Check order** after usage: the local state (unsafe or unreadable is exit 22; no session is
  `not_logged_in`, exit 3, before any network use); then the state lock (exit 18 after 45
  seconds, with nothing changed); then the session and the cache are read again under it and the
  sync runs, holding the lock until the rename of `vault.json`. A sync that waited behind a logout
  finds no session and stops with `not_logged_in`. A sync run inside a command that already holds
  the lock (the first sync of `auth login`, the follow-up sync of a write) runs under that lock and
  never takes it twice. The command never opens the agent socket and works with no agent running.
- Every run starts with one token refresh (the access token is never on disk), which rotates the
  stored refresh token. A `401` on `/sync` refreshes once more and retries once; a second `401` is
  `sync_failed`.
- The sync is accepted only when the server's `profile.key` equals the session's protected key
  (compared as wire text). A different, missing or unparsable key is `session_expired`, exit 6;
  the session file and the cache are kept.
- Output: `synced 3 items, 1 folder` (singular and plural); `{"items": N, "folders": N,
  "synced_at": "..."}` under `--json`, counting what was written.
- When entries could not be held (`bitwarden-contracts.md` section 9.1) the command still exits
  0 and writes one warning with the count only: `1 entry could not be read and was left out` or
  `N entries could not be read and were left out`. A cipher the cache keeps but the read view
  cannot show (a blob cipher `tyr` cannot read, `local-state.md` section 3; a readable one is an
  ordinary item and is not warned about) is a second warning with its own
  count: `1 item is stored in a format tyr cannot read yet and was left out` or `N items are stored
  in a format tyr cannot read yet and were left out`. `items` counts the personal untrashed login
  items of the read view.
- Exit codes: 3, 6, 7, 18, 22, 1. JSON: `vault_sync`.

### 3.7 `tyr vault status`

- Reports the agent as `reachable`, `unreachable` (no answer), or `incompatible` (protocol version
  differs), the lock state and idle timeout when reachable, and the last sync time.
- `last_sync` is the `synced_at` of the cache, RFC 3339 UTC, or `null` when there is no cache. The
  local state is read first: an unsafe or unreadable state directory or cache is exit 22 and the
  agent is not contacted. It never reads `account.json` or `session.json`.
- Exit 0 whenever it can report, including when the agent is unreachable or incompatible: that
  state is part of the output. It does not restart the idle timer (`ipc-contract.md` section 6.2).
- When the socket directory or file fails the safety check (`TM-SOCK-9`), `tyr` does not connect,
  reports the agent as `unreachable` and prints one warning line on stderr that names the
  directory. A missing directory or socket file is plain `unreachable` with no warning.
- JSON: `vault_status`.

### 3.8 `tyr item list`

- Lists login items from the cache: ID, name, username, folder. The cache holds the server's own
  cipher objects; the items listed are the read view derived from them on every read
  (`local-state.md` section 3): the personal, untrashed login items. Needs the agent to decrypt
  names and usernames. Nothing else is decrypted: no password, TOTP seed, notes or URI is sent to
  the agent for this command.
- Check order, after usage: (1) the local state, before any socket use: an unsafe or unreadable
  state is exit 22, no session is `not_logged_in` (3), no `vault.json`, or one of version 1 or 2,
  is `not_synced` (14); (2) the
  agent: 11 or 12 (never started by `tyr`); (3) the key: one `status` request; when the vault is
  locked and a prompt is possible ([section 5](#5-prompting-and-non-interactive-use)) the master
  password is asked and the vault is unlocked (up to 3 attempts, each under the state lock of
  3.4, so exit 18 is possible after the prompt), otherwise exit 4
  and no `unlock` or `decrypt` request is sent; (4) the decrypt and the output. These steps run
  also when the cache holds nothing to decrypt, so the exit code never depends on the content of
  the vault. A `locked` answer to the `decrypt` request itself (the idle timer fired in between)
  is exit 4 with no second prompt.
- Fields: `username` is `null` when the item has none; `folder` is the folder's name, `null` when
  the item has no folder, when its folder's name could not be decrypted, or when the folder is not
  in the cache.
- `--folder <NAME or ID>` keeps an item when its folder's ID equals the value or its folder's name
  matches it. `--name <NAME>` keeps items whose name matches. Both sides are compared after
  lower-casing (`str::to_lowercase`), with no trimming and no Unicode normalization. Several
  folders with the same name: the items of all of them are kept. A value that matches nothing,
  an empty value included, is an empty result. Items without a folder cannot be selected. Both
  flags together keep the items that satisfy both. Each flag is given at most once. The values
  are never echoed, logged or put in an error (`TM-LEAK-2`).
- `--trash` lists only the trashed personal login items instead of the untrashed ones (an item
  with a `deletedDate`, `bitwarden-contracts.md` section 9.1). `--folder`, `--name` and `--uri`
  combine with it as usual. The document is the same `item_list` and the human columns are the
  same: no new field, and no deletion date. Given at most once.
- `--uri <URL>` keeps the items with a URI that matches the URL, by the rules of
  [section 6](#6-item-selection-and-ambiguity) (`bitwarden-contracts.md` section 19), and combines
  with the two flags above. It is the only flag that makes `item list` decrypt URIs, and it does
  so in the agent: one more request (`match-uri`, `ipc-contract.md` section 6.8) with the URIs of
  the items left by the other flags. An agent that does not announce the `uri-match` capability is
  exit 12, before any `decrypt` request, and only when `--uri` is given. An empty value matches
  nothing and sends nothing. URIs that could not be decrypted are not matched and are counted in
  one warning on stderr: `N URIs could not be decrypted and were not checked`.
- Order: by lower-cased name, then the name as stored, then username (none first), then ID.
- Damaged entries: an item whose item key, name or username cannot be decrypted is left out; a
  folder whose name cannot be decrypted is not named (its items stay listed with `folder: null`
  and `--folder <ID>` still selects them). Exit 0 with one warning on stderr per kind, with the
  count only: `N items could not be decrypted and were left out`, `N folders could not be
  decrypted and were left out`. The counts are of the whole cache, before the filters. When
  nothing could be decrypted at all (typically the agent holds another account's key) the
  command is exit 1 `internal` with an empty stdout.
- An empty result is exit 0: `[]` and a newline under `--json`, nothing at all in human mode.
- Human output: one line per item, no header, no padding, columns separated by two
  spaces: `<id>  <name>  <username>  <folder>`; a missing username or folder is an empty column.
  Every control character of a value is printed as `?`.
- Exit codes: 3, 4, 5, 11, 12, 14, 17, 18, 22, 130, 2, 1. JSON: `item_list`.

```console
$ tyr item list --folder example-folder
3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a01  example-unique  alice  example-folder
$ tyr item list --trash
3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a04  example-old  alice
```

### 3.9 `tyr item get <item>`

```text
tyr item get <item> [--field <FIELD>] [--username <NAME>] [--folder <NAME or ID>] [--uri <URL>] [--newline | --no-newline]
```

- Shows one item. `<item>` is required, exactly one; each flag at most once. Selection is in
  [section 6](#6-item-selection-and-ambiguity): `<item>` is an ID, a URL or a name, and the picker
  of [section 6.1](#61-picker-and-fuzzy-matching) may open. The values of
  `<item>`, `--username`, `--folder` and `--uri` are never echoed, logged or put in an error
  (`TM-LEAK-2`).

- Usage errors (exit 2): `--field` with `--json`; `--newline` with `--no-newline`; either of them
  with `--json`; either of them without `--field`; a `--field` value that is not listed below.

- Check order, after usage: (1) the one of [section 3.8](#38-tyr-item-list) (local state,
  `not_synced`, the agent, the key and the prompt); (2) the selection: one `decrypt` request for the
  names and usernames exactly as `item list`, then, when `<item>` contains `://` or `--uri` is
  given, the `match-uri` requests of section 6 (the agent must announce `uri-match`, otherwise exit
  12 before any `decrypt` request), then the warnings for skipped entries and unchecked URIs, then
  exit 8 or 9; (3) the absent check, from the cache alone with no request (exit 13); (4) a second
  `decrypt` request for the chosen item only, then the output. A `locked` answer after step 1 is
  exit 4 with no second prompt. The command never uses the network and never syncs.

- What is decrypted for the chosen item, by mode (`item get` never sends the TOTP secret to the
  agent; `has_totp` and the password mask are read from the cache):

  | Mode | Second `decrypt` request | Output |
  | :-- | :-- | :-- |
  | human | every URI and the notes | the labelled view below |
  | `--json` | the password, every URI and the notes | `item_get` |
  | `--field password`, `--field notes` | that field | the value |
  | `--field uri` | the first URI only | the value |
  | `--field id`, `name`, `username`, `folder` | none | the value from the selection |

  The request is not sent when there is nothing to decrypt.

- Human output: `label: value` lines in this order, a line only for what the item has: `id`,
  `name`, `username`, `password: ********` (eight asterisks, whatever the length), `uri` (one line
  per URI), `folder`, `totp: yes` or `totp: no` (always), `notes`. Control characters print as
  `?`; in notes a line break starts a new line indented by two spaces. Only the labels may be
  painted (see the output rules, "Colour"). Always ends with a newline. The password is not
  decrypted in this mode.

- `--field <FIELD>` prints that one value and nothing else: its exact bytes, never sanitized and
  never masked, then the newline rule below. Fields: `id`, `name`, `username`, `password`, `uri`
  (the first URI), `notes`, `folder`. The TOTP secret is not a field and is never printed; the
  code comes from `item totp`.

- `--field` is exit 13 when the item has none: `username`, `password` or `notes` absent; `uri`
  with no URI; `folder` when the folder is `null` (no folder, a folder missing from the cache, or
  a folder whose name could not be decrypted). It is decided before the second request.

- Damaged: when a field of the second request cannot be decrypted or is not UTF-8, the command is
  exit 1 `internal` (`item_undecryptable`, [section 8](#8-errors)) and stdout is empty. No partial
  item is printed, so `null` always means that the item has none.

- `--json`: one line with the `item_get` document, then a newline. `username`, `password` and
  `notes` are `null` when absent; `uris` is every URI in the stored order, `[]` when none;
  `folder` is the name or `null`, as in `item list`.

- Trailing newline of a single value (`item get --field` and the human output of `item totp`): a
  newline when stdout is a terminal, nothing after the value when it is not (a pipe, a file), so
  `tyr item get x --field password | wl-copy` copies the value alone. `--newline` always writes it
  and `--no-newline` never does. JSON documents and the human view of `item get` always end with
  a newline.

- Exit codes: 3, 4, 5, 8, 9, 11, 12, 13, 14, 17, 18, 22, 130, 2, 1. JSON: `item_get`, secrets unmasked.

### 3.10 `tyr item totp <item>`

```text
tyr item totp <item> [--username <NAME>] [--folder <NAME or ID>] [--uri <URL>] [--newline | --no-newline]
```

- Prints the current code. The code follows RFC 6238; the agent computes it from the item's TOTP
  secret (`ipc-contract.md` section 2), so the secret never reaches the `tyr` process. Only the
  code, the period and the remaining seconds cross the socket.
- The supported secret forms are those of `bitwarden-contracts.md`: a bare Base32 key, and
  `otpauth://totp/` with SHA1, SHA256 or SHA512, 6 to 8 digits and a period of 1 s or more, and
  `steam://` (5 characters of the Steam alphabet). Strict: a bad or out-of-range parameter is
  exit 15, never a silent default.
- Check order, after usage (`--newline` with `--no-newline`, or either with `--json`, is exit 2):
  (1) the one of [section 3.8](#38-tyr-item-list); (2) the agent must announce the `totp`
  capability, otherwise exit 12 with the usual message, before any `decrypt` request; (3) the
  selection of `item get` (the `uri-match` capability and the warning for unchecked URIs
  included); (4) an item with no TOTP secret is exit 13, with no
  request; (5) one `totp` request with the item's TOTP cipherstring and its wrapped item key.
- Mapping of the answer: `ok` is the output; `locked` is exit 4; `unsupported` is
  `totp_unsupported`, exit 15; `invalid_request` is exit 1 `internal` (`item_undecryptable`);
  `too_large` and `internal` are exit 1; a timeout or closed connection is exit 11.
- Output: the code and the newline rule of [3.9](#39-tyr-item-get-item). Under `--json` the
  `item_totp` document and a newline. `remaining_secs` runs from `period` down to 1. `code` is 6
  to 8 digits, or 5 characters of the Steam alphabet for a `steam://` secret. The code is SECRET:
  never logged, never on stderr.
- Exit codes: 3, 4, 5, 8, 9, 11, 12, 13, 14, 15, 17, 18, 22, 130, 2, 1. JSON: `item_totp` (`code`,
  `period`, `remaining_secs`).

### 3.11 `tyr folder list`

- Lists folders: ID and name. Needs the agent to decrypt names. The check order is the one of
  [section 3.8](#38-tyr-item-list), and it runs also when there are no folders.
- Order: by lower-cased name, then the name as stored, then ID. Folders are listed even when they
  hold no item. A folder whose name cannot be decrypted is left out with the warning of 3.8; when
  nothing could be decrypted the command is exit 1 `internal`.
- Human output: `<id>  <name>`, one line per folder, control characters printed as `?`. An empty
  result is `[]` under `--json` and nothing in human mode.
- Exit codes: 3, 4, 5, 11, 12, 14, 17, 18, 22, 130, 2, 1. JSON: `folder_list`.

### 3.12 `tyr config list`

- Lists every known key with its effective value and its source (`default`, `file` or `env`,
  [section 13](#13-the-configuration-file)). It reads the configuration file only: no agent, no
  network, no state directory, no account.
- Human output: one line per key, ordered by key, no header: `<key>  <value>  <source>`, two
  spaces; an array value is printed space-joined and an unset `pinentry.program` as an empty
  value. `--json`: `config_list`, an array ordered by key.
- Exit codes: 16, 1. JSON: `config_list`.

```console
$ tyr config list
cli.default_uri_match  domain  default
cli.fuzzy_match  false  default
cli.log_level  warn  default
cli.picker  false  default
pinentry.args    default
pinentry.program    default
```

### 3.13 `tyr config get <key>`

- Prints the effective value of one key and a newline, always (also when stdout is not a
  terminal). `<key>` is required, exactly one, and must be a known key; an unknown key is exit 2
  `tyr: unknown configuration key. Run: tyr config list`.
- `--json`: `config_get`, `{key, value, source}`.
- Exit codes: 2, 16, 1. JSON: `config_get`.

### 3.14 `tyr config set <key> <value>...`

- Takes exactly one value for a scalar key (more is exit 2 `usage`) and one or more for an array
  key, for example `tyr config set pinentry.args -- --timeout 30`; an empty array is written by
  `unset`. Validates the key and the values before touching the disk: an unknown key is exit 2 as
  above, a value outside the key's set is exit 2 `tyr: invalid value; the accepted values are:
  <list>` (the list is `tyr`'s own, never the typed text). Then it writes the file ([section
  13.6](#136-writing)).
- Human output: `set <key>`. When the key has an environment variable and it is set, one warning
  `<VARIABLE> is set and overrides the configuration file`. `--json`: `config_set`, `{key, value}`,
  the value written (an array of strings for an array key).
- A file `tyr` must not rewrite is exit 16: `config_unsafe` (a symbolic link, another owner, a
  group or other write bit) or `config_invalid` (the file is not valid, section 13.3).
- Exit codes: 2, 16, 1. JSON: `config_set`.

### 3.15 `tyr config unset <key>`

- Removes the key from the file. It succeeds, and writes nothing, when the key is not in the file
  or the file is absent. The table that held it is kept, even when it is now empty. Writing and
  refusals are those of `config set`.
- Human output: `unset <key>`. `--json`: `config_unset`, `{key}`.
- Exit codes: 2, 16, 1. JSON: `config_unset`.

### 3.16 `tyr config path`

- Prints the absolute path of the configuration file and a newline. It works when the file is
  absent, unsafe or invalid, and never reads the file: it is how the person finds the file a
  16 error is about. With neither `XDG_CONFIG_HOME` nor `HOME` usable it is exit 16
  `config_invalid`.
- `--json`: `config_path`, `{path, exists}` (`exists` is whether anything is at that path).
- The path is PRIVATE (`TM-LEAK-2`); this command is the only place `tyr` prints it.
- Exit codes: 16, 1. JSON: `config_path`.

### 3.17 `tyr password generate`

```text
tyr password generate [--length <N>] [--no-lowercase] [--no-uppercase] [--no-digits] [--no-symbols]
tyr password generate --passphrase [--words <N>] [--separator <TEXT>] [--capitalize]
[--include-digit]
```

- Prints one generated value, the `v0.3.0` generator (D7). It needs no account, no agent and no
  network, and loads no configuration file ([section 13.4](#134-which-commands-load-it)). It reads
  and writes no state. The random bytes come from the OS, through `tyr-random`, into
  `tyr-generator` (`crate-layout.md` section 3).
- **Password mode** (the default). `--length <N>`: the number of characters, default 20, no fixed
  minimum, at most 128. The classes are lower-case letters, upper-case letters, digits and symbols
  (`!@#$%^&*`), all on by default; `--no-lowercase`, `--no-uppercase`, `--no-digits` and
  `--no-symbols` each turn one off. All four off is exit 2.
  - The guarantee: every enabled class appears at least `min(3, floor(length / enabled classes))`
    times. When that is 0 (the length is below the number of enabled classes) it is exit 2, with a
    hint to turn a class off or to lengthen the value. Characters and their positions are chosen
    without bias (rejection sampling). There is no ambiguous-character option and no per-class
    minimum flag. A short `--length` weakens the guarantee: length 8 with four classes guarantees 2
    of each.
- **Passphrase mode**: `--passphrase`. `--words <N>`: default 6, minimum 3, maximum 20.
  `--separator <TEXT>`: default `-`, may be empty. `--capitalize`: the first letter of each word
  (off by default). `--include-digit`: one random digit appended to one randomly chosen word (off
  by default). The words come from the EFF large word list.
- A password flag (`--length`, `--no-lowercase`, `--no-uppercase`, `--no-digits`, `--no-symbols`)
  with `--passphrase`, or a passphrase flag (`--words`, `--separator`, `--capitalize`,
  `--include-digit`) without it, is exit 2. So is a value out of its range, and a flag given twice.
- Output: the value and the newline rule of [3.9](#39-tyr-item-get-item) (`--newline`,
  `--no-newline`; either of them with `--json` is exit 2). Under `--json` the `password_generate`
  document, `{"password": "<value>"}`, for both modes, then a newline. The value is SECRET: stdout
  only, never logged, never on stderr, zeroized after printing (`TM-MEM-12`, `TM-LEAK-6`).
- Check order: usage (2) only. There is nothing else to check.
- Exit codes: 0, 2, 1. JSON: `password_generate`.

```console
$ tyr password generate --length 16
example-generated-value
$ tyr password generate --passphrase --words 4 --capitalize
Example-Words-Here-Only
```

### 3.18 The write commands, in common

`v0.3.0` (#43, designed in #132). Eight commands change the vault on the server: `tyr folder
create`, `tyr folder rename`, `tyr folder delete`, `tyr item create`, `tyr item edit`, `tyr item
delete`, `tyr item restore` and `tyr item repair`. They follow the one sequence of `local-state.md`
section 6 and the rules
below. Each is specified in its own section (3.20 to 3.27); the input of `item create` and
`item edit` is in 3.19. They are written and tested on the pinned Vaultwarden only
(`threat-model.md` section 9, "Server scope of writes").

- **Every write uses the network and none works offline** (section 9). None asks for a
  confirmation (D8): `item delete` without `--permanent` moves to the trash, and `--permanent`,
  `folder delete` and the others do what they say. Under `--json` the document of section 7 is the
  only output; a human line names an ID and never a name or a secret.
- **Check order** (decided here; it is the sequence of `local-state.md` section 6, written out). A
  failure stops the command at its step and later steps do not run:
  1. usage (2);
  2. the configuration (16, [section 13](#13-the-configuration-file));
  3. the local state before any socket or network use: unsafe or unreadable is 22, no session is
     `not_logged_in` (3), no cache, a cache of version 1 or 2, and for `item create` a cache whose
     `user_id` is `null` (`encryptedFor`, `bitwarden-contracts.md` section 21.10), is `not_synced`
     (14);
  4. **when the agent is needed** (the next point): the agent (11, 12, and the capability the
     command needs: `encrypt`, and `encrypt-compare` for the password comparison, both 12); then
     the unlock of a locked vault, by a prompt (section 5) or exit 4 when none is possible, each
     attempt under the state lock as in 3.4 (so 18 is possible here);
  5. a first resolution of the selector and of the refusals (8, 9, 19) against the cache just read,
     with no lock held, so that a command that is going to be refused asks no secret;
  6. the item secrets (10, 130, 17, 2), in the order of section 5, with no lock held;
  7. the state lock, once (18);
  8. the account, the session and the cache are read again; the email, the KDF and the protected
     key must equal what was read before the prompts, else `not_logged_in` (3) with the message
     `tyr: the account changed while the prompt was open. Run: tyr auth login`, and nothing was
     sent;
  9. the selector and the refusals are resolved again against that cache (a stale first answer
     changes here at worst into 8, 9 or 19);
  10. `encrypt` (when the command encrypts), the request, the cache update of
      `local-state.md` section 7, a follow-up sync included, and the release of the lock.
- **Agent and key.** `item create`, `item edit`, `folder create` and `folder rename` always need
  the agent, an unlocked vault and the `encrypt` capability: they encrypt. `item delete`, `item
  restore` and `folder delete` encrypt nothing and need the agent and the key **only when a name
  is used**: when the argument has the shape of a UUID and an object with that ID is in the cache,
  and no narrowing flag needs a decryption (`--username`, `--uri`, or `--folder` by name), the
  command never opens the agent socket and works with a locked vault or with no agent running, as
  `vault sync` does. The exit lists below say which codes this removes. A `locked` answer to an
  `encrypt` or `decrypt` request (the idle timer fired between the key probe and the request) is
  exit 4 with no second prompt.
- **Item candidate set** (D10, D11). By **name** or **URL**: personal, untrashed login items only, a
  blob cipher `tyr` reads included (`bitwarden-contracts.md` section 22.7), by the exact rules of
  [section 6](#6-item-selection-and-ambiguity), never the picker of #49 and never fuzzy matching,
  even when that is enabled. By **ID**: any stored cipher object, then the refusals of section 8 (an
  organization item, a non-login, a trashed one and, for `item edit`, a blob cipher get their own
  `code`, never "no match"). More than one match is exit 9 and none is exit 8, with nothing sent. An
  ID that is not in the cache is `no_match`, exit 8, with the hint `Run: tyr vault sync` added (the
  item may be new on the server). A name or a URL never selects a trashed, organization or non-login
  item, nor a blob cipher `tyr` cannot read. A blob cipher it reads is selected like any login;
  `item edit` then refuses it (`read_only_format`).
- **Folder selector.** `<folder>` (an argument, or the value of `--folder` and `--set-folder`) is an
  ID or an exact name, by the rule of 3.8: equal after `str::to_lowercase()`, no trimming, no
  substring. When it has the shape of a UUID and a folder has that ID, that folder is the match, and
  only if none has is it tried as a name. Zero matches is exit 8 with the message `tyr: no folder
  matches. Run: tyr folder list`; several is exit 9 with the folder IDs in `candidates`
  (`tyr: 2 folders match: <ID>, <ID>. Use the ID.`). A folder whose name cannot be decrypted is
  selectable by ID only. Two folders may have the same name on the server (made elsewhere), so
  exit 9 stays possible.
- **The exit lists** below follow the convention of 3.1 to 3.11: 16 is possible in every command
  and is not repeated. Exit 18 is in each list, and 130 where a prompt can open.

### 3.19 Input of `item create` and `item edit`

Decided in #132 (it amends D6: the non-secret fields are flags **or** keys of one JSON document;
no item secret is ever in argv or in the environment, `TM-LEAK-4`). There are three input paths, with
the same validation behind each, so a value is accepted or refused the same way whichever path
carried it.

1. **Field flags**, with the secrets asked only on request (below).
2. **Line flags** `--password-stdin`, `--totp-stdin` and `--notes-stdin`: the fields whose flag
   was given are read from stdin in the fixed order password, TOTP secret, notes. The password and
   the TOTP secret are one line each. The notes are everything after, up to end of input, with one
   final newline dropped, so they can be several lines. Each is read straight into a zeroizing
   buffer of fixed capacity (`TM-MEM-12`). End of input before a wanted line is exit 10. A write
   never reads the master password from stdin: a locked vault is unlocked by a prompt or is exit 4
   (section 5).
3. **`--stdin-json`**: one JSON document on stdin for the whole item (`item create`) or the whole
   edit (`item edit`), described by `cli-input.schema.json` (`item_create_input`,
   `item_edit_input`) and `cli-input-examples/`. It is exclusive with every field flag, every secret
   flag and every `--*-stdin` flag: exit 2 when combined. On `item edit` the selector and its
   narrowing flags stay in argv.

**Flags.**

| Command | Field flags | Secret flags (take no value) |
| :-- | :-- | :-- |
| `item create` | `--name <NAME>` (required unless `--stdin-json`), `--username <NAME>`, `--uri <URL>` (repeatable), `--folder <NAME or ID>` | `--password`, `--password-stdin`, `--generate`; `--totp`, `--totp-stdin`; `--notes`, `--notes-stdin` |
| `item edit <item>` | `--set-name`, `--set-username`, `--set-folder <NAME or ID>`, `--add-uri <URL>` (repeatable); the clears below | the same |

- Each non-repeatable flag is given at most once. On `item edit`, `--username`, `--folder` and
  `--uri` keep the meaning of [section 6](#6-item-selection-and-ambiguity): they **narrow the
  selection**; `--set-*` and `--add-uri` are the edits.
- **Secrets are asked only on request**, on create and edit alike. The password: exactly one of
  `--password` (a prompt), `--password-stdin` or `--generate`. The TOTP secret: `--totp` (a prompt)
  or `--totp-stdin`. The notes: `--notes` (a prompt of one line) or `--notes-stdin`. Two sources
  for one field is exit 2. Each field takes its source from its own flag, so `--password-stdin --notes`
  reads the password from stdin and asks the notes on the prompt. `item create --name x` makes an item
  with no password and asks nothing.
  A prompt flag with `--no-prompt`, or with no terminal and no pinentry, is exit 10
  (`prompt_required`), before any prompt and before any request. Cancel at any prompt is exit 130,
  nothing sent, the cache untouched.
- **A new password is asked once**: no repeat dialog, on the terminal or in pinentry
  (`pinentry-protocol.md` section 5.3). `--generate` uses the defaults of `tyr password generate`
  (3.17: 20 characters, the four classes) and takes no options; anything else is `tyr password
  generate ... | tyr item ... --password-stdin`. The generated value is never printed by the write
  command.
- **Trimming and limits.** A TOTP secret is trimmed of ASCII white space at both ends by the CLI
  before `encrypt`; a password is never trimmed. A prompt answer or a stdin line (password, TOTP
  secret) holds at most 1024 bytes: exit 2 `the input line is too long`, as today. The notes from
  stdin or from JSON hold at most 7439 bytes, the largest plaintext whose type 2 cipherstring fits
  the server's 10,000 characters (`bitwarden-contracts.md` section 21.2): exit 2 beyond. A password
  and a TOTP secret of a JSON document hold at most 1024 bytes too, the same validation as a line.
- **Empty and clear.** An empty value is never stored. An empty secret (typed, a stdin line or
  JSON) and an empty value of `--name`, `--username`, `--uri`, `--folder`, `--set-*` and `--add-uri`
  are exit 2 (`usage`), nothing sent. `item edit` clears a field only with `--clear-username`,
  `--clear-password`, `--clear-totp`, `--clear-notes`, `--clear-folder` and `--clear-uris`: a clear
  sends `null` (`uris`: an empty list). There is no `--clear-name`. `--clear-X` together with a flag
  that sets `X` is exit 2, except `--clear-uris` with `--add-uri`, which **replaces** the list.
  `item edit` with no edit at all (no `--set-*`, `--add-uri`, `--clear-*` and no secret flag) is
  exit 2.

**The `--stdin-json` document.** At most 64 KiB, UTF-8, one JSON object; an unknown key, a wrong
type or a duplicate key is exit 2.

- Keys: `name`, `username`, `folder` (a name or an ID, resolved as the flag), `password`,
  `generate` (`true`; exclusive with `password`), `totp`, `notes`, and `uris` on create and
  `add_uris` on edit: arrays of `{"uri": "<URL>", "match": <rule name or null>}`, `match` optional.

- On create `name` is required and no value may be `null`. On edit an absent key leaves the field
  alone, `null` clears it (`"name": null` is exit 2), and `"uris": null` empties the list (with
  `add_uris`: replaces it). An edit document with no key is the "no edit" usage error above.

- **The match rule names**, the rules of `bitwarden-contracts.md` section 19 and the values of
  `cli.default_uri_match` ([section 13.2](#132-keys)):

  | Name | Wire number |
  | :-- | --: |
  | `domain` | 0 |
  | `host` | 1 |
  | `starts_with` | 2 |
  | `exact` | 3 |
  | `never` | 5 |

  `null` or an absent `match` is the default rule (no number is stored). `regex` (4) is not
  accepted on write: a pattern needs a URI to be the pattern, as for the setting.

- **Memory.** The document is read into a zeroizing buffer and each secret string is copied out
  into a zeroizing value. The JSON parser's intermediate copies are best effort (`threat-model.md`
  `TM-MEM-12`); the line flags are the path with the full guarantee.

- Where it is parsed: `crate-layout.md` section 4.

**URIs.** Flags add entries with `match: null`; a per-URI rule exists only in the JSON document.
Every URI `tyr` writes carries its `uriChecksum` (`bitwarden-contracts.md` section 21.18). Stored
entries are never reordered or removed, and added ones come after them. There is no removal of one
URI.

**Stored checksums**, on every `item edit` that keeps the list (not with `--clear-uris`): the agent
decrypts each stored URI and its checksum.

- An entry with **no checksum** (absent, `null` or empty: what `tyr` 0.3.0 wrote) gets one. Its
  other members go back as stored. So an edit that only sets the stored password again on such an
  item does send the update, with no history entry, and `changed` is `true`.
- An entry with a **wrong** checksum, or a URI or checksum that cannot be decrypted, goes back byte
  for byte. It is never recomputed: official clients use the checksum to notice a URI changed
  behind their back. The command exits 0 with one warning on stderr: `URIs with a wrong or
  unreadable checksum, left as stored: N. Official Bitwarden clients hide them and delete them when
  they save the item; replace them with --clear-uris and --add-uri.`
- A correct entry goes back byte for byte.

**Password history** (D14, `bitwarden-contracts.md` section 21.11), on `item edit` only:

- When the edit sets a password on an item that has a stored password, the CLI sends the stored
  cipherstring as `same_as` in the `encrypt` entry of the new password (`ipc-contract.md` section
  6.9), and the agent answers `same`. **Equal** (`same: true`): the new cipherstring is discarded;
  `login.password`, `passwordHistory` and `login.passwordRevisionDate` are untouched. **Different**
  (`same: false`), and also `--clear-password`: the old cipherstring goes, byte for byte, in front
  of `passwordHistory` as `{"password": <old>, "lastUsedDate": <now>}`, the list is cut to 5 (the
  oldest are dropped), and `login.passwordRevisionDate` is set to the same time (RFC 3339 UTC, the
  CLI's clock). No stored password and a new one: no history entry, and the revision date is set.
- Nothing of the old password reaches the CLI. The agent side (`same_as`, `same`, the capability
  `encrypt-compare`, in `tyr-keyring`, `tyr-ipc`, `tyr-agent-server` and `tyr-agent-client`) is
  implemented by #138. An agent without `encrypt-compare` is exit 12 on an edit that sets a
  password over a stored one, and only there.

A guided field-by-field dialogue (a wizard) for `item create` and `item edit` is not in `v0.3.0`;
it is the follow-up #157 (section 11).

### 3.20 `tyr item create`

```text
tyr item create --name <NAME> [--username <NAME>] [--uri <URL>]... [--folder <NAME or ID>]
                [--password | --password-stdin | --generate] [--totp | --totp-stdin]
                [--notes | --notes-stdin]
tyr item create --stdin-json
```

- Creates one login item. Input is 3.19; the common rules and the check order are 3.18.
  Duplicate item names are allowed: nothing is compared with the cache.

- **Request.** One `encrypt` group with `new_item_key: true` (the item gets its own key, so the
  item is created in the format the server's own clients write): the name, the username, the
  password, the TOTP secret (entry kind `totp`), the notes and each URI are the entries. The body
  is that of `bitwarden-contracts.md` section 21.2 with `type` 1, `key` the wrapped item key,
  `encryptedFor` the cache's `user_id`, `login` (`username`, `password`, `totp`, `uris`), `notes`,
  `folderId`, `organizationId` `null`, `favorite` `false`, `reprompt` 0, and no
  `lastKnownRevisionDate`. The exact body (#137), against 21.2:

  ```json
  {"type": 1, "key": "<wrapped item key>", "encryptedFor": "<user_id>", "name": "<2.>",
   "notes": "<2.>" or null, "folderId": "<uuid>" or null, "organizationId": null,
   "favorite": false, "reprompt": 0,
   "login": {"username": "<2.>" or null, "password": "<2.>" or null, "totp": "<2.>" or null,
             "uris": [{"uri": "<2.>", "uriChecksum": "<2.>", "match": <rule number> or null}]}}
  ```

  Every `<2.>` is a type 2 cipherstring under the item key. An absent secret, username or note is
  `null` and is not an entry of the `encrypt` group; `uris` is `[]` when there is none, and each URI
  has its `uriChecksum` (21.18). The entries of the one group are, in order, the name, the username,
  the password, the TOTP secret, the notes, each URI and then each URI's checksum. The plaintext
  buffers are wiped as soon as `encrypt` has answered. The answer's cipher object (21.7) is added to
  the cache byte for byte.

- **Checks.** A cache with no `user_id` is `not_synced` (14). A `--folder` that matches no folder
  is 8 and several is 9. A TOTP secret the agent refuses (`unsupported`) is `totp_unsupported`
  (15) with the message of section 8 and nothing is sent to the server.

- **Output.** The `item_create` document `{"id": "<uuid>"}`, where `id` is `null` only when the
  server accepted the create with an answer `tyr` could not read (section 8; the follow-up sync
  runs). Human: `created <id>`.

- Exit codes: 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 17, 18, 20, 21, 22, 130, 1. JSON:
  `item_create`.

```console
$ tyr item create --name example-site --username alice --uri https://example.test --password
Password:
created 3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a05
```

### 3.21 `tyr item edit <item>`

```text
tyr item edit <item> [--username <NAME>] [--folder <NAME or ID>] [--uri <URL>]
                     [--set-name <NAME>] [--set-username <NAME>] [--set-folder <NAME or ID>]
                     [--add-uri <URL>]... [--clear-username] [--clear-password] [--clear-totp]
                     [--clear-notes] [--clear-folder] [--clear-uris]
                     [--password | --password-stdin | --generate] [--totp | --totp-stdin]
                     [--notes | --notes-stdin]
tyr item edit <item> [--username <NAME>] [--folder <NAME or ID>] [--uri <URL>] --stdin-json
```

- Changes fields of one login item. `<item>` is an ID, a URL or a name, selected as in 3.18 with
  the narrowing flags of [section 6](#6-item-selection-and-ambiguity). The input is 3.19; with no
  edit at all it is exit 2. Always needs the agent, an unlocked vault and `encrypt`.
- **Body.** The update body of `bitwarden-contracts.md` section 21.4, built from the cached object
  with only the edited fields replaced. `lastKnownRevisionDate` is the cached `revisionDate` text,
  unchanged (21.6); `encryptedFor` is the cache's `user_id`; the edited fields are encrypted under
  the item's key (the `key` of the cached object, unwrapped by the agent) or under the user key when
  `key` is `null` (21.14). Every field the table does not edit goes back as stored, unmodelled ones
  and custom fields included. The password rule is 3.19.
- **By ID**, the refusals come before the narrowing flags: an item `tyr` does not edit answers
  with its own `code` whatever `--username`, `--folder` or `--uri` say. **By name or URL**, an item
  whose stored object holds a cipherstring that is not type 2 is no candidate, as the other refused
  items are not. "The shape of a cipherstring" is `<type>.` followed by one to three base64 parts
  of 24 characters or more, or the untyped `<iv>|<ciphertext>` of type 0.
- **Clearing an empty field** still sends the request. `--clear-password` on an item with no
  password adds no history entry and leaves the revision date alone.
- **No-op.** Non-secret values are not compared with the stored ones: the request is sent. When
  the only edit is a password the agent found equal to the stored one and no stored URI lacks a
  checksum (3.19), nothing is sent: exit 0, `changed` false, the output of `item edit` below.
- **Refusals** (exit 19, section 8) are checked before any prompt, in the order organization item,
  not a login, unreadable format, trashed, unsupported encryption: the last is any string value of
  the stored object, at any depth and unmodelled ones included, that has the shape of a
  cipherstring and is not type 2. An item is never edited in a format `tyr` cannot write back.
- **Stale revisions.** An edit sent over a revision the server has moved on from is refused by the
  server like any other rejection (section 8: `write_rejected`, 20). The command syncs and fails;
  the retry is the user's (`bitwarden-contracts.md` section 21.8, D4).
- **Output.** `item_edit`: `{"id": "<uuid>", "changed": true}`. Human: `edited <id>`, or
  `unchanged <id>` when `changed` is false.
- Exit codes: 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 17, 18, 19, 20, 21, 22, 130, 1. JSON:
  `item_edit`.

### 3.22 `tyr item delete <item>`

```text
tyr item delete <item> [--username <NAME>] [--folder <NAME or ID>] [--uri <URL>]
tyr item delete <item> --permanent [--username <NAME>] [--folder <NAME or ID>]
```

- Moves one login item to the trash; with `--permanent` it purges the item for good. No
  confirmation (D8).
- **Selectors.** Without `--permanent`: ID, URL or name, with the narrowing flags, as `item get`.
  With `--permanent`: an **ID or a name only**, with `--username` and `--folder`; a URL as `<item>`
  or `--uri` is exit 2. A name is compared by the name rule of section 6 and, as for every write,
  selects personal, untrashed logins only, so a **trashed item is purged by ID only**
  (a name never selects one). Several matches are exit 9 and none is exit 8, with nothing sent.
- **Refusals** (exit 19): an organization item and a non-login by ID; and `item
  delete` without `--permanent` on an item already in the trash (`item_trashed`), because a second
  trash moves the server's retention clock (`bitwarden-contracts.md` section 21.13); the hint
  names `--permanent` and `item restore`. A purge of a trashed item by ID is allowed. The type
  guard on cipherstrings does not apply: nothing is encrypted. A blob cipher is trashed and
  purged like any login, by name when `tyr` reads it and by ID also when it cannot: no cipher body
  is sent (`bitwarden-contracts.md` section 22.5).
- **Narrowing an ID.** The flags narrow an item named by ID too, a trashed one included: a
  mismatch is exit 8 and nothing is sent. The refusals of an ID come before the flags and before
  any unlock. An ID that no cached object has is still tried as a name (section 6); when nothing
  matches it is exit 8 with the hint to run `tyr vault sync`.
- **Agent.** By ID with no narrowing flag that needs a decryption, none (3.18). By name, with
  `--username`, with `--uri` or with `--folder` by name, the agent decrypts names as `item get`
  does and the vault is unlocked. Exit 4, 5, 11, 12, 17 and 130 occur only on those paths.
- **Cache** (`local-state.md` section 7): the trash is an ordinary sync inside the command; a purge
  removes the entry. A purge repeated is `400` (`bitwarden-contracts.md` section 21.9), so an item
  already gone is `write_rejected` (20) after its sync.
- **Output.** `item_delete`: `{"id": "<uuid>", "permanent": false}`. Human: `trashed <id>`, or
  `deleted <id>` with `--permanent`.
- Exit codes: 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 17, 18, 19, 20, 21, 22, 130, 1. JSON:
  `item_delete`.

### 3.23 `tyr item restore <id>`

- Moves one item out of the trash. The argument is an **ID only**: anything that is not a UUID is
  exit 2, and no narrowing flag exists. It never needs the agent, a key or a prompt: it works with
  a locked vault and with no agent running, as `vault sync` does.
- An ID that is not in the cache is exit 8. **Refusals** (exit 19): an organization item, a
  non-login, and an item that is not in the trash (`item_not_trashed`). A blob cipher, readable or
  not, is restored like any login: no cipher body is sent.
- **Cache.** The server answers with the full cipher object (`bitwarden-contracts.md` section
  21.7) and the entry of that ID is replaced by its bytes.
- **Output.** `item_restore`: `{"id": "<uuid>"}`. Human: `restored <id>`.
- Exit codes: 2, 3, 6, 7, 8, 14, 18, 19, 20, 21, 22, 1. JSON: `item_restore`.

### 3.24 `tyr folder create <name>`

- Creates a folder. The name is encrypted by the agent (`encrypt`, one group under the user key)
  and sent. An empty name is exit 2. A name that a cached folder already has (equal after
  lower-casing; undecryptable names are not compared) is `folder_exists`, exit 19, nothing sent,
  and checked again under the lock. Always needs the agent, an unlocked vault and `encrypt`.
- **Cache.** The folder object of the answer is added to the folder list.
- **Output.** `folder_create`: `{"id": "<uuid>"}`, `id` `null` only for an unreadable `2xx`. Human:
  `created <id>`.
- Exit codes: 2, 3, 4, 5, 6, 7, 11, 12, 14, 17, 18, 19, 20, 21, 22, 130, 1. JSON: `folder_create`.

### 3.25 `tyr folder rename <folder> <new-name>`

- Renames a folder. `<folder>` is selected as in 3.18; `<new-name>` is checked as in 3.24
  (`folder_exists` also when the name is the folder's own: nothing is compared away). Always needs
  the agent, an unlocked vault and `encrypt`.
- **Cache.** The folder entry of that ID is replaced by the folder object of the answer.
- **Output.** `folder_rename`: `{"id": "<uuid>"}`. Human: `renamed <id>`.
- Exit codes: 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 17, 18, 19, 20, 21, 22, 130, 1. JSON:
  `folder_rename`.

### 3.26 `tyr folder delete <folder>`

- Deletes a folder, whatever it holds: the items stay, without a folder
  (`bitwarden-contracts.md` section 21.12). No count is printed, and no confirmation (D8).
  `<folder>` by ID with the folder in the cache needs no agent and no key (3.18); by name it does.
- **Cache.** An ordinary sync inside the command, which also shows the items without a folder.
  A folder already gone is `400` on the server, so it is `write_rejected` (20) after that sync.
- **Output.** `folder_delete`: `{"id": "<uuid>"}`. Human: `deleted <id>`.
- Exit codes: 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 17, 18, 20, 21, 22, 130, 1. JSON:
  `folder_delete`.

### 3.27 `tyr item repair [<item>]`

```text
tyr item repair [<item>] [--username <NAME>] [--folder <NAME or ID>] [--uri <URL>]
                [--all | --uri-checksums] [--dry-run]
```

- Fixes what an earlier version of `tyr` wrote wrong. There is one repair, **URI checksums**:
  `tyr` 0.3.0 wrote URIs with no `uriChecksum`, so official Bitwarden clients hide them and delete
  them when they save the item (`bitwarden-contracts.md` section 21.18). `--all`, every repair, is
  the default; `--uri-checksums` names that one. Giving both is exit 2.
- **Which items.** With no value, every personal login item of the cache, **the trash included**
  (an official client can restore an item and then save it). `<item>` (an ID, else a URL, else a
  name, as in [section 6](#6-item-selection-and-ambiguity)), `--username`, `--folder` and `--uri`
  keep items, and **every** match is repaired: there is no `ambiguous_match`. A value that keeps
  nothing is `no_match` (8). Organization items and blob ciphers are never touched. Items added on
  another device are seen after a sync: run `tyr vault sync` first.
- Always needs a sign-in, a cache and an unlocked vault (3.18), with no confirmation prompt.
- **What is written.** One update per affected item, the body of 21.4 with only the missing
  checksums added; `lastKnownRevisionDate` is the cached `revisionDate`. Password history and
  `passwordRevisionDate` are untouched. A wrong or unreadable checksum is left as stored (3.19).
- `--dry-run` reports what would be repaired and sends nothing.
- **Failures.** An update the server refuses (the item changed since the last sync, say) is
  reported and the run goes on, after a sync; the exit is 20. Any other failure stops the run, the
  items not reached are `not_attempted`, and the exit is that failure's (21 for an unknown
  outcome: run `tyr vault sync` before repairing again). Running it again repairs what is left
  and has nothing to add to what was repaired.
- **Output.** `item_repair`:
  `{"dry_run": false, "items": [{"id": "<uuid>", "missing": 2, "unverified": 0, "result":
  "repaired"}]}`. Only items with something missing or wrong are listed. `result` is `repaired`,
  `planned` (dry run), `unverified` (nothing missing, a checksum wrong or unreadable),
  `unsupported` (the item holds an encryption `tyr` does not write back), `rejected`, `unknown` or
  `not_attempted`. Human: one line each, `repaired <id>  missing 2, unverified 0`, or `nothing to
  repair`. When a URI is left unverified, the warning of 3.19 is written on stderr.
- Exit codes: 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 14, 17, 18, 20, 21, 22,
  130, 1. JSON: `item_repair`.

## 4. Starting the agent

The user starts the agent by running `tyr-agent [--idle-timeout <DURATION>]`. It stays in the
foreground, logs to stderr (level from `TYR_LOG`, default `info`), and exits on `SIGTERM`
(`TM-MEM-5`: exit zeroizes like lock). The CLI never spawns it (`ipc-contract.md` section 8), and
`tyr` has no start or stop command. The agent starts locked.

The agent hardens itself first thing at start: it sets `RLIMIT_CORE` to 0 and makes the process
non-dumpable (Linux) or denies debugger attach (macOS), and it refuses to start when either fails
(`TM-MEM-6`, `TM-MEM-7`). It prints `tyr-agent: cannot disable core dumps` or `tyr-agent: cannot
deny debugger attach` on stderr and exits 1, before it touches the socket. No flag or variable
turns this off. `tyr` does the first step too and fails with the `internal` error of
[section 8](#8-errors) when it cannot (`TM-MEM-11`).

- `--idle-timeout` is the name of the idle timeout setting that `TM-MEM-2` leaves to this issue.
  The default is 15 minutes (`TM-MEM-2`). The value is an integer with a unit `s`, `m`, or `h`,
  for example `15m` (decided here). The timer restarts on each successful use (`ipc-contract.md`
  section 8).

- `auth login` needs the agent, so first use takes two steps: run `tyr-agent`, then
  `tyr auth login`. Exit 11 and its message are the guide:

  ```text
  tyr: the agent is not running. Start it with: tyr-agent
  ```

- A protocol version mismatch is exit 12 with the message to stop the agent and start it again
  (`ipc-contract.md` section 5).

The units below are documentation examples, not shipped files. A systemd user unit, for
`systemd.service(5)`, saved as `~/.config/systemd/user/tyr-agent.service`:

```ini
[Unit]
Description=tyr agent

[Service]
ExecStart=/usr/local/bin/tyr-agent --idle-timeout 15m
Restart=on-failure

[Install]
WantedBy=default.target
```

A launchd agent, for `launchd.plist(5)`, saved as `~/Library/LaunchAgents/example.tyr-agent.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>example.tyr-agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/tyr-agent</string>
    <string>--idle-timeout</string>
    <string>15m</string>
  </array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
```

Shipped units, socket activation, and a `tyr` command that starts or stops the agent are
non-goals ([section 11](#11-non-goals-and-follow-ups)).

## 5. Prompting and non-interactive use

- By default `tyr` prompts on the controlling terminal with echo off. Prompt text goes to the
  terminal, never to stdout, so `tyr item get x --field password | cmd` can still prompt. This
  follows the prompting guidance of the Command Line Interface Guidelines (<https://clig.dev>).
- **Pinentry is opt-in.** When `pinentry.program` is set ([section 13.2](#132-keys)) the master
  password and the TOTP code are asked through that program, always, with or without a terminal,
  and there is no fallback to the terminal. The email is not a secret and is never asked through
  pinentry: it is asked on the terminal, or comes from `--email`. The protocol, the check of the
  program and the child process are in [`pinentry-protocol.md`](pinentry-protocol.md).
- The scripted path is `--password-stdin`, on `auth login` and `vault unlock` only, after the
  precedent of `docker login --password-stdin`. Line 1 of stdin is the master password. On
  `auth login`, line 2 is the TOTP code, read only when the server asks for a second factor. (The
  write commands have stdin flags of their own for item secrets, above.)
- The master password, TOTP codes, and tokens are never accepted in argv or in an environment
  variable (`TM-LEAK-4`, `TM-LEAK-5`). From `v0.3.0` no item secret (a password, a TOTP secret,
  notes) is either; the write commands take them from a prompt, from a line flag on stdin or from the
  `--stdin-json` document ([section 3.19](#319-input-of-item-create-and-item-edit)). Their
  non-secret flags (name, username, URI, folder) are PRIVATE data in argv and in the shell history.
- **Item secrets** (`v0.3.0`, #132): the password, the TOTP secret and the notes of `item create`
  and `item edit`. Nothing is asked unless a flag asks for it (`--password`, `--totp`, `--notes`;
  the line flags `--password-stdin`, `--totp-stdin`, `--notes-stdin`; `--generate`; or the
  `--stdin-json` document), as 3.19 says. The order is the unlock of a locked vault first (its own
  hold of the state lock, section 3.4), then the password, the TOTP secret and the notes, asked
  once each, never twice. The source is chosen once for the command, as below, but on a write the
  stdin flags are for item secrets only: the unlock **never reads stdin**, so a locked vault is
  unlocked by pinentry or the terminal, or is exit 4 under `--no-prompt` or with no prompt
  possible. A prompt flag (`--password`, `--totp`, `--notes`) with `--no-prompt`, or with neither a
  terminal nor a pinentry, is exit 10 (`prompt_required`) before any prompt or request. End of
  input before a wanted stdin line is exit 10, Ctrl-C or a cancel at any prompt is exit 130 with
  nothing sent and the cache untouched, and an over-long line is exit 2. The item-secret dialogues
  are those of `pinentry-protocol.md` section 5.3 and a port of the Vault context
  (`crate-layout.md` section 4). The `--stdin-json` document is read whole, once, before any prompt.
- The source of the secrets is chosen once per command: `--password-stdin`, then `--no-prompt`
  (nothing is asked), then the configured pinentry, then the terminal.
- A prompt is possible when `--no-prompt` is absent and either a pinentry is configured or a
  controlling terminal can be opened.
- A read command (`item list`, `item get`, `item totp`, `folder list`) on a locked vault prompts for
  the master password, unlocks, and continues when a prompt is possible. Otherwise it fails with
  exit 4. The prompt comes after the state, cache and agent checks, and fails like `vault unlock`:
  a wrong password is exit 5, Ctrl-C is 130 and an over-long line is 2. As in `vault unlock`, every
  attempt takes the state lock after the prompt (section 3.4): the command may wait up to 45 seconds
  behind a write, with no output, and then fail with exit 18. Read commands have no
  `--password-stdin`. `folder list` is covered here too (decided
  here), because it decrypts folder names.
- A command that needs input it cannot get (`auth login` or `vault unlock` without a terminal and
  without `--password-stdin`, or `--email` on a first login) fails with exit 10.
- Wrong password or wrong code: one attempt, no retry loop, on `auth login` and under
  `--password-stdin`.
- At unlock (`vault unlock` and the unlock of a read command) a wrong master password is asked
  again, 3 attempts in total, then exit 5. Pinentry always asks again, and its dialog reopens with
  `Wrong master password (attempt N of 3)`. The terminal asks again only when stdin is a
  terminal (with stdin piped or redirected it is one attempt) and first writes `Wrong master
  password.` on the terminal, never on stdout or stderr. Each attempt is one `unlock` request.
  Ctrl-C or a cancel at any attempt is exit 130, and any other error ends the loop.
- End of input on stdin before the wanted line is exit 10. An empty line is an empty value and is
  sent as it is.
- Ctrl-C (or Ctrl-\\) typed at a terminal prompt restores the terminal and ends the command with
  `cancelled`, exit 130; stdout stays empty. Ctrl-Z is ignored while a prompt is open.
- A configured pinentry that cannot be used (an unsafe or missing program, a protocol error, no
  display) is exit 17 `pinentry_unsafe` or `pinentry_failed`. Cancelling the dialog is `cancelled`,
  exit 130, as Ctrl-C at the terminal. `TM-ACTOR-8` is answered in
  [`pinentry-protocol.md`](pinentry-protocol.md) section 3.

Consequence for scripts: a script that has a controlling terminal, or a configured pinentry, and
runs a read command on a locked vault will be prompted. Such scripts must pass `--no-prompt`. GUI
launchers and editor plugins can unlock once a graphical pinentry is configured.

## 6. Item selection and ambiguity

- `<item>` is an item ID (a UUID), a URL or an exact, case-insensitive name. There is no substring
  or fuzzy matching unless `item get` or `item totp` is configured for it ([section
  6.1](#61-picker-and-fuzzy-matching)). When `<item>` has the shape of a UUID (hex of either case)
  the candidates are the items with that ID, and only if no item has that ID is it tried further.
  When `<item>` contains `://` it is a URL: the candidates are the items with a URI that matches it,
  and only if no item has one is it tried as a name (so an item named like a URL stays reachable). A
  bare host such as `github.com` is a name; select by it with `--uri`. A name matches when both
  sides are equal after `str::to_lowercase()`, with no trimming and no normalization.
- A URI matches a URL by the rule stored with it, or by the default rule when it has none
  (`bitwarden-contracts.md` section 19): base domain, host, starts with, exact, regular
  expression or never. The default rule is `cli.default_uri_match` ([section
  13.2](#132-keys)), base domain unless changed. The agent decrypts the URIs and compares them;
  `tyr` only learns which items matched, so no URI reaches its memory. Equivalent domains are not
  applied (#104).
- `--username` and `--folder` narrow the match, always, also after a match by ID. `--username`
  keeps candidates whose username equals the value after lower-casing (an item without a username
  never matches; an empty value matches nothing). `--folder` is the rule of
  [section 3.8](#38-tyr-item-list). `--uri` keeps the candidates with a URI that matches its value
  by the same rules (a bare host such as `github.com` is read as `http://github.com`), after the
  ID, URL or name step and after the other two flags, so it sends only the candidates that are
  left. With a URL as `<item>` and `--uri` together, both must match. An empty `--uri` matches
  nothing.
- Items whose item key, name or username cannot be decrypted are not candidates, and the count
  warnings of `item list` are written on stderr whatever the outcome. A URI that cannot be
  decrypted does not match; the number of them is one more warning, `N URIs could not be
  decrypted and were not checked`, also whatever the outcome. The agent must announce the
  `uri-match` capability when `<item>` contains `://` or `--uri` is given, otherwise the command is
  exit 12 before any `decrypt` request. When something was sent and
  nothing was usable the command is exit 1 `internal` (`undecryptable`), with no warning. An ID
  whose item is in the cache but was skipped is not "no match": it is exit 1 `internal`
  (`item_undecryptable`), with no fallback to a name.
- Zero matches is exit 8. More than one match is exit 9; `tyr` never picks one (the person can,
  [section 6.1](#61-picker-and-fuzzy-matching)).
- The write commands (`item edit`, `item delete`) use these rules with a narrower candidate set
  and with an ID that reaches any stored object: see 3.18. Neither the picker nor fuzzy matching of
  #49 reaches them.
- The ambiguity message prints the number of matches and the hint to narrow with `--username`,
  `--folder` or `--uri`, or to run `tyr item list --name <NAME>` or `tyr item list --uri <URL>`.
  In human mode the line also lists the candidate IDs; the JSON `message` does not, the IDs are
  in `candidates`, in the order of `item list` (lower-cased name, name, username, ID). It does not
  print names, usernames, or folders, and it does not echo the typed name, because `TM-LEAK-2`
  forbids PRIVATE data in an error shown by default.
- The no-match message does not echo the typed name either, for the same reason.
- `item list` is the way to see which items collided, at the cost of a second command.

```text
tyr: 2 items match: 3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a02, 3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a03. Narrow with --username, --folder or --uri, or run: tyr item list --name <NAME> or tyr item list --uri <URL>
```

### 6.1 Picker and fuzzy matching

Added by #49. Both are off unless the configuration file turns them on (`cli.picker`,
`cli.fuzzy_match`, [section 13.2](#132-keys)), and both reach `item get` and `item totp` only
(#43 D10): a write command, `item list` and `folder list` behave the same whatever the two keys
say. With both off, selection is exactly the rules above.

- **When the picker opens.** `cli.picker` is on, neither `--json` nor `--no-prompt` is given, the
  controlling terminal can be opened, and there are two or more matches (by ID, URL or name, after
  the narrowing flags) or at least one fuzzy one. It does not depend on stdin or stdout, which may
  be pipes, nor on a configured pinentry. Otherwise the outcome is exit 9 or 8 as above. A single
  exact match is used with no picker.
- **Fuzzy matching.** Only when the rules above end in no match, and only with the picker: the
  candidates are then the items whose name, lower-cased, has the characters of `<item>`,
  lower-cased, in order (a subsequence). `--username`, `--folder` and `--uri` narrow them as
  usual; names only, never IDs, usernames or folder names. An empty `<item>` matches nothing. A
  fuzzy match is **never used without being chosen**, even when it is the only one, so with the
  picker off or unable to open `cli.fuzzy_match` has no effect.
- **Order.** Exact matches keep the order of `item list`. Fuzzy ones come with those whose name
  starts with the text first, then those that contain it, then the rest by the shortest stretch of
  the name that holds the characters; ties keep the order of `item list`.
- **The menu** is drawn on the terminal, never on stdout or stderr: a header with the position,
  then one row per item with its name, username and folder (what there is of them), control
  characters as `?`, cut to the width, at most ten rows at once. Up and Down (or `k` and `j`)
  move, Enter chooses, Esc, `q`, Ctrl-C and Ctrl-\ end the command with `cancelled`, exit 130.
  Input typed before the menu appeared is discarded. The menu is erased and the terminal restored
  when it closes. It decrypts nothing that selection does not already decrypt.
- `item totp` offers the same items as `item get`; choosing one with no TOTP secret is exit 13.
- The warnings for skipped entries and unchecked URIs are written before the menu. No lock is held
  and nothing is sent to the server while it is open. If the agent locks meanwhile, the next
  request is exit 4.

## 7. Output

- `--json` is global. Each command writes one JSON document (RFC 8259) to stdout, with `tyr`'s own
  field names (not the Bitwarden API shape) and with secrets unmasked.

- The documents and their commands:

  | Command | Document (`$defs` name in the schema) |
  | :-- | :-- |
  | `auth login` | `auth_login`: `logged_in`, `state`, `items`, `folders`, `synced_at` |
  | `auth logout` | `auth_logout`: `logged_in`, `state` |
  | `auth status` | `auth_status`: `logged_in`, `server`, `email` |
  | `vault unlock`, `vault lock` | `vault_unlock`, `vault_lock`: `state` |
  | `vault sync` | `vault_sync`: `items`, `folders`, `synced_at` |
  | `vault status` | `vault_status`: `agent`, `state`, `idle_timeout_secs`, `last_sync` |
  | `item list` (also with `--trash`) | `item_list`: array of `id`, `name`, `username`, `folder` |
  | `item get` | `item_get`: `id`, `name`, `username`, `password`, `uris`, `folder`, `notes`, `has_totp` |
  | `item totp` | `item_totp`: `code`, `period`, `remaining_secs` (`code` is 6 to 8 digits, or 5 characters for a Steam secret) |
  | `folder list` | `folder_list`: array of `id`, `name` |
  | `item create` | `item_create`: `id` (`null` only for an unreadable `2xx`) |
  | `item edit` | `item_edit`: `id`, `changed` |
  | `item delete` | `item_delete`: `id`, `permanent` |
  | `item restore` | `item_restore`: `id` |
  | `item repair` | `item_repair`: `dry_run`, `items` of `id`, `missing`, `unverified`, `result` |
  | `folder create` | `folder_create`: `id` (`null` only for an unreadable `2xx`) |
  | `folder rename`, `folder delete` | `folder_rename`, `folder_delete`: `id` |
  | `config list` | `config_list`: array of `key`, `value`, `source` |
  | `config get` | `config_get`: `key`, `value`, `source` |
  | `config set` | `config_set`: `key`, `value` (a string or an array of strings, as the key) |
  | `config unset` | `config_unset`: `key` |
  | `config path` | `config_path`: `path`, `exists` |
  | `password generate` | `password_generate`: `password` (the value, for both modes; SECRET) |
  | any error | `error`: `error` with `code`, `message`, `exit_code` (1 to 21, or 130 for `cancelled`), and `candidates` |

- Folders are shown by name in item documents, and `null` when the item has none. Timestamps are
  RFC 3339 in UTC.

- Under `--json`, an error is one JSON object on stderr with a stable `code` string, a human
  `message`, and the exit code. stdout stays empty on error.
  The JSON `message` has no `tyr:` prefix (only the human stderr line has it), and under `--json`
  every stderr line is a JSON object, with the error document as the last line.

- stdout carries only the requested data. Prompts, warnings, and errors go to stderr. Nothing SECRET
  goes to stderr (`TM-LEAK-6`). A decrypted value reaches stdout only from a command whose purpose
  is to print it: `item list` and `folder list` (names and usernames), `item get` and `item totp`;
  and `password generate`, which prints a value it generated. A write command prints an ID and
  nothing it decrypted, encrypted or was given (`TM-LEAK-6`).

- Colour only when the stream it is written to is a terminal, and never when `NO_COLOR` is set
  (<https://no-color.org>) or under `--json`. Each stream decides for itself: stdout for human
  output and `--help`/`--version`, stderr for errors, warnings and usage errors. Colour is
  decoration only: every word stays in the text, and nothing a vault or the user supplied (a name,
  a username, a URI, a note, a value of `item get`, `item totp` or `config get`) is ever painted.
  What is painted: labels and configuration keys (bold), IDs and configuration sources (dim),
  state words (green for `unlocked`, `reachable`, `logged in`, `synced`, `set`, `unset`; yellow
  for `locked`, `unreachable`, `incompatible`, `logged out`, `not logged in`), the `tyr:` prefix
  of an error (bold red) and `warning:` (bold yellow), and the clap help headings and usage. There
  is no `--color` flag and no `CLICOLOR` or `CLICOLOR_FORCE`. No pager.

- Human output may change freely. The JSON is a compatibility contract from `v0.1.0`: before `1.0`
  changes are additive only (new optional fields, new documents), and a breaking change is called
  out in `CHANGELOG.md`.

Schema and examples:

- `cli-output.schema.json` is hand-written, JSON Schema draft 2020-12, and is the source of truth
  (design first). It is not generated from Rust types. Each document is a `$defs` entry; the root
  accepts any of them.
- `cli-examples/` has one synthetic example per command (named after the `$defs` entry, with `-`
  for `_`) and one per exit code (`error-exit-NN-<code>.json`; from `v0.3.0` one per `code` of
  exits 19, 20 and 21 too). Every example validates against
  its `$defs` entry.
- A contract test validates the real `tyr --json` output against this schema file, and `just test`
  (so `just check` and CI) validates the examples against it.
- The schema was written before any code emitted JSON. If a feature issue finds a field it cannot
  produce, changing the field is a contract change and is made here first.

## 8. Errors

The exit codes are fixed. `sysexits(3)` is not used: it has no slot for locked, not logged in, or
ambiguous, and its codes (64 and up) cannot carry the distinctions scripts need here.

| Exit | Class | `code` strings | When |
| --: | :-- | :-- | :-- |
| 0 | Success | | |
| 1 | Internal or unexpected | `internal`, `unsupported`, `client_version_refused` | `auth login` on a server that requires a newer client; unexpected failure; includes agent errors `internal`, `invalid_request`, `too_large`, an unknown KDF |
| 2 | Usage error | `usage`, `already_logged_in` | Bad flags or arguments |
| 3 | Not logged in | `not_logged_in` | Any command that needs an account |
| 4 | Vault locked | `vault_locked` | A read needs the key and no prompt is possible |
| 5 | Authentication failed | `wrong_password`, `wrong_totp_code`, `unsupported_two_factor` | Login or unlock |
| 6 | Session expired | `session_expired` | Refresh token rejected; log in again |
| 7 | Server unreachable, rate limited or sync failed | `server_unreachable`, `rate_limited`, `sync_failed` | `auth login`, `vault sync`, and every write command before its request was sent or when the server limits it (the table of the server's answers below) |
| 8 | No item matches | `no_match` | `item get`, `item totp`, `item edit`, `item delete`, `item restore`, `item repair`, a folder selector (3.18) |
| 9 | Ambiguous match | `ambiguous_match` | `item get`, `item totp`, `item edit`, `item delete`, a folder selector (3.18); `candidates` are item IDs, or folder IDs for a folder |
| 10 | Input required but no prompt possible | `prompt_required` | Non-TTY without `--password-stdin`, or `--no-prompt`; on a write, an item-secret prompt flag (`--password`, `--totp`, `--notes`) with `--no-prompt` or with no prompt possible, or end of input before a wanted stdin line (3.19) |
| 11 | Agent not answering | `agent_unavailable` | The message prints `tyr-agent` as the command to run |
| 12 | Agent protocol version mismatch | `agent_version_mismatch` | The message says to restart the agent; also an agent without the `uri-match` capability, when a URL or `--uri` is used, and an agent without `encrypt` (every write that encrypts) or without `encrypt-compare` (`item edit` that sets a password over a stored one) |
| 13 | Field absent on the item | `field_absent` | `item totp` with no TOTP, `--field` on an absent field |
| 14 | Vault not synced | `not_synced` | `item list`, `folder list`, `item get`, `item totp` when logged in and `vault.json` is absent, or is of version 1 (`v0.1.0`) or 2 (`v0.2.0`; the cache of `v0.3.0` is version 3): sync again |
| 15 | TOTP secret not supported | `totp_unsupported` | `item totp` on a secret in a format `tyr` does not support; `item create` and `item edit` with a TOTP secret the agent refuses |
| 16 | Configuration unusable | `config_unsafe`, `config_invalid` | Any command that loads the configuration file ([section 13](#13-the-configuration-file)); `config set` and `config unset` on a file `tyr` must not rewrite |
| 17 | Pinentry unusable | `pinentry_unsafe`, `pinentry_failed` | A command that has to ask through the configured pinentry: `auth login`, `vault unlock`, `item list`, `item get`, `item totp`, `folder list`, and the write commands that unlock or ask an item secret ([`pinentry-protocol.md`](pinentry-protocol.md)) |
| 18 | State busy | `state_busy` | Any command that takes the state lock (`auth login`, `auth logout`, `vault sync`, every unlock, the write commands) and could not within 45 seconds: another `tyr` command is changing the state. It changed nothing and is safe to run again unchanged (`local-state.md` section 6) |
| 19 | Write refused | `organization_item`, `not_a_login`, `unreadable_format`, `read_only_format`, `item_trashed`, `item_not_trashed`, `unsupported_encryption`, `folder_exists` | A write that `tyr` refuses before any request (below). Reason for a number of its own: repeating never helps, and it is neither a usage error, a server fault nor an internal one, so a script must tell it from 20 and 21 |
| 20 | Write rejected | `write_rejected` | The server answered a write with a JSON `400` or `422`: not applied; the command synced and failed. Reason: the one failure where "run it again" is right after a sync, unlike 19 and 21 |
| 21 | Outcome unknown | `outcome_unknown` | A write whose request was sent and got no usable answer, or a `3xx`, a `5xx` or an answer over 1 MiB: the change may have been applied. Reason: the only failure that must not be repeated blindly, a create would duplicate |
| 22 | State unusable | `state_unsafe`, `state_unreadable` | Any command that reads or writes the state directory, when it or a file in it fails the ownership and mode rules (`state_unsafe`) or cannot be read (`state_unreadable`, `local-state.md` section 5). Reason for a number of its own (#43 D13): the user has to act on the state directory; it is neither a `tyr` bug, as `internal` suggests, nor something to run again |
| 130 | Cancelled | `cancelled` | Ctrl-C at a prompt (the shell's convention for SIGINT, 128 + 2) |

The schema binds each `code` to its exit code.

Mapping of the agent error codes (`ipc-contract.md` section 7) to this table:

| Agent code | Exit | `code` |
| :-- | --: | :-- |
| `locked` | 4 | `vault_locked`, after the prompt path of section 5 fails or is not possible; also from `decrypt` after the key probe (no second prompt) |
| `wrong_password` | 5 | `wrong_password` |
| `unsupported` (unknown KDF) | 1 | `unsupported` |
| `unsupported` (from `totp`: the secret's format or cipherstring type) | 15 | `totp_unsupported` |
| `unsupported` (from `encrypt`, a `totp` entry: the secret's format; `item create`, `item edit`) | 15 | `totp_unsupported`, the write message below; nothing is sent to the server |
| `unsupported` (request level, from `encrypt`: an agent built before it, which the capability check catches first) | 12 | `agent_version_mismatch` |
| `unsupported` (per item, from `encrypt`: an item key that cannot be unwrapped) | 1 | `internal` |
| `locked` (from `encrypt`) | 4 | `vault_locked`, with no second prompt |
| `invalid_request`, `too_large`, `internal` (from `encrypt`) | 1 | `internal` |
| `invalid_request` | 1 | `internal` |
| `invalid_request` (from `totp`: the secret or its key could not be decrypted) | 1 | `internal`, the `item_undecryptable` message |
| `too_large` | 1 | `internal` |
| `internal` | 1 | `internal` |

Agent connection outcomes: no answer (connection refused, no such file, or a dead socket file) is
exit 11; a `hello` with a different protocol version is exit 12.

The cases the issue names:

| Case | Exit | Message (one line on stderr, human mode) |
| :-- | --: | :-- |
| Wrong password | 5 | `tyr: wrong master password. Run the command again.` |
| TOTP failure | 5 | `tyr: the two-factor code was rejected. Run: tyr auth login` |
| Other second factor | 5 | `tyr: only TOTP two-factor is supported. Use a TOTP method, then run: tyr auth login` |
| Client version refused | 1 | `tyr: the server requires a newer client than this tyr. Update tyr, then run: tyr auth login` |
| Token expiry | 6 | `tyr: the session expired. Run: tyr auth login` |
| Locked vault, no prompt | 4 | `tyr: the vault is locked and no prompt is possible. Run: tyr vault unlock` |
| Server offline | 7 | `tyr: cannot reach the server. Check the network, then run: tyr vault sync` |
| Server offline, at login | 7 | `tyr: cannot reach the server. Check the network and --server, then run: tyr auth login` |
| Certificate not accepted | 7 | `tyr: the server's certificate was not accepted. For a private CA run: tyr auth login --ca-file <PATH>` |
| Answer not understood | 7 | `tyr: the server answered something tyr does not understand. Check --server, then run: tyr auth login` |
| Rate limited | 7 | `tyr: the server is limiting sign-in attempts. Wait a minute, then run: tyr auth login` |
| Rate limited, at sync | 7 | `tyr: the server is limiting requests. Wait a minute, then run: tyr vault sync` |
| Cancelled | 130 | `tyr: cancelled.` |
| Input line too long | 2 | `tyr: the input line is too long.` |
| First sync failed, at login | 7 | `tyr: logged in, but the first sync failed. Run: tyr vault sync` |
| Sync failed | 7 | `tyr: the sync failed; the previous cache is kept. Run: tyr vault sync` |
| Vault not synced | 14 | `tyr: the vault has not been synced. Run: tyr vault sync` |
| State busy | 18 | `tyr: another tyr command is changing the state. Run the command again.` |
| Account changed during a prompt | 3 | `tyr: the account changed while the prompt was open. Run: tyr auth login` |
| TOTP secret not supported | 15 | `tyr: the item's TOTP secret is in a format tyr does not support.` |
| TOTP secret not supported, on a write | 15 | `tyr: the TOTP secret is in a format tyr does not support.` |
| Empty result | 0 | none: `item list` prints nothing (`[]` under `--json`) |
| No match | 8 | `tyr: no item matches. Run: tyr item list` |
| Ambiguous result | 9 | see [section 6](#6-item-selection-and-ambiguity) |
| Non-TTY, no stdin flag | 10 | `tyr: a prompt is needed but not possible. Use --password-stdin or run from a terminal.` |
| Agent absent | 11 | `tyr: the agent is not running. Start it with: tyr-agent` |
| Version mismatch | 12 | `tyr: the agent speaks another protocol version. Stop it and start it again: tyr-agent` |

Two messages are exit 17 (no path, no argument, no value; the program is `tyr config get
pinentry.program`):

| Case | Code | Message (human mode) |
| :-- | :-- | :-- |
| Unsafe program | `pinentry_unsafe` | `tyr: the pinentry program or its directory has unsafe ownership or permissions. Fix them, or choose another: tyr config set pinentry.program <PATH>` |
| Unusable program | `pinentry_failed` | `tyr: the pinentry program could not be used. Check it: tyr config get pinentry.program` |

Three messages are exit 16 (no path, no value; the path is `tyr config path`):

| Case | Code | Message (human mode) |
| :-- | :-- | :-- |
| Unsafe configuration | `config_unsafe` | `tyr: the configuration file or its directory has unsafe ownership or permissions. Fix them. Its path: tyr config path` |
| Invalid configuration | `config_invalid` | `tyr: the configuration file is not valid. Fix it. Its path: tyr config path` |
| Not rewritable | `config_unsafe` | `tyr: the configuration file is managed outside tyr and was not changed. Edit it where it is managed.` |

The eight refusals of exit 19 (`v0.3.0`, #132; `read_only_format` of #152). Each is decided from the
cache alone, before any prompt and any request, and checked again under the state lock. Each message
is one line, says what to do, and names no item, no folder and no ID beyond the one the user typed.
When several apply the order is: organization, not a login, unreadable or read-only format, trashed
or not trashed, unsupported encryption.

| `code` | When | Message (human mode) |
| :-- | :-- | :-- |
| `organization_item` | any item write on a cipher with an `organizationId` | `tyr: the item belongs to an organization and tyr does not change those. Use another client.` |
| `not_a_login` | any item write on a cipher whose `type` is not 1 | `tyr: the item is not a login and tyr changes logins only. Use another client.` |
| `unreadable_format` | `item edit` on a blob cipher `tyr` cannot read (`bitwarden-contracts.md` section 22.7); any write on a stored object that cannot be read at all | `tyr: the item is stored in a format tyr cannot read yet and tyr changes only what it can read. Use another client.` |
| `read_only_format` | `item edit`, `--set-folder` included, on a blob cipher `tyr` reads: it never writes a blob (22.5) | `tyr: the item is stored in a format tyr reads but does not write yet. Use another client to change it.` |
| `item_trashed` | `item edit` on a trashed item; `item delete` without `--permanent` on a trashed item (a second trash moves the server's retention clock, 21.13) | `tyr: the item is in the trash. Run: tyr item restore <ID>, or delete it for good with: tyr item delete <ID> --permanent` |
| `item_not_trashed` | `item restore` on an item that is not in the trash | `tyr: the item is not in the trash. Run: tyr item delete <ID>` |
| `unsupported_encryption` | `item edit` only: any string value of the stored object, at any depth, unmodelled ones included, that has the shape of a cipherstring and is not type 2. `item delete` and `item restore` are exempt: they encrypt nothing | `tyr: the item holds a value in an encryption format tyr does not support. Use another client.` |
| `folder_exists` | `folder create` or `folder rename` to a name a cached folder already has | `tyr: a folder with that name already exists. Choose another name.` |

**The server's answers to a write** (`v0.3.0`, #132). The classification is by status and
structure, never by message text (`bitwarden-contracts.md` section 8.1); each row of its section 21.8
is here. A write is repeated automatically in one case only, the `401` (D4); every other failure
is the user's to repeat. The cache effect of each success is in `local-state.md` section 7.

| Answer (`bitwarden-contracts.md` 21.8) | Result |
| :-- | :-- |
| `200` with the expected body | success; the cache update of `local-state.md` section 7 |
| `200` or any `2xx` whose body is not what the write expects | **success**: the write was applied (21.9). The follow-up sync runs; a create's `id` is `null`; the warning below only when that sync fails |
| `401`, HTML | refresh the token once and repeat the write once (no write was applied, 21.8), then `session_expired`, exit 6 |
| `400` or `422` with a JSON error body, on any write | `write_rejected`, exit 20: **not applied**. The command runs one ordinary sync under the lock it already holds, then fails with `tyr: the server rejected the change; the vault was synced. Check the item, then run the command again.`; when that sync fails the message is `tyr: the server rejected the change. Run: tyr vault sync, then run the command again.` Nothing is retried. This is the D13 fallback: a stale revision, an item or a folder that is gone, a dangling folder and the others are not told apart, and no message text is read. The "sync, and retry once" of 21.8 is the user's retry |
| `422` or `400`, HTML (the server could not read the body) | `internal`, exit 1, not applied: a `tyr` bug |
| `429` | exit 7 `rate_limited`, nothing applied: `tyr: the server is limiting requests; nothing was changed. Wait a minute, then run the command again.` |
| DNS or connection failure before the request left | exit 7 `server_unreachable`, nothing applied: `tyr: cannot reach the server; nothing was changed. Check the network, then run the command again.` |
| TLS or certificate failure | exit 7 `server_unreachable`, nothing applied: the certificate message above |
| a timeout or a dropped connection after the request was sent; a `3xx`; a `5xx`; a body over 1 MiB | `outcome_unknown`, exit 21: `tyr: no answer from the server; the change may have been applied. Run: tyr vault sync, and check before running the command again.` **No sync is attempted**: a second request of up to 30 seconds would outlast the 45-second bound of the state lock |

A write the server accepted whose cache update or follow-up sync then failed is **exit 0**, the
document of section 7, and one warning on stderr: `the change was saved, but the local cache could
not be updated. Run: tyr vault sync`.

The two messages of the local state (`local-state.md`) are exit 22:

| Case | Code | Message (human mode) |
| :-- | :-- | :-- |
| Unsafe state | `state_unsafe` | `tyr: the tyr state directory or a file in it has unsafe ownership or permissions. Fix them, or remove the directory and log in again.` |
| Unreadable state | `state_unreadable` | `tyr: the tyr state is unreadable. Remove the state directory and log in again.` |

Three messages are `internal` with exit 1: the
refusal to run without disabled core dumps (`TM-MEM-11`), a vault nothing of which could be
decrypted and an item that could not be decrypted:

| Case | Message (human mode) |
| :-- | :-- |
| Core dumps cannot be disabled | `tyr: cannot disable core dumps` |
| Nothing decrypted | `tyr: the vault could not be decrypted with the key the agent holds. Run: tyr vault lock, then tyr vault unlock` |
| Item undecryptable | `tyr: the item could not be decrypted. Run: tyr vault sync` |

Message rules:

- Every message is one line on stderr, says what failed and what to run next, and starts with
  `tyr:`. The wording above is guidance; the `code` and the exit code are the contract.
- No message contains a SECRET or PRIVATE datum (`TM-LEAK-1`, `TM-LEAK-2`): no names, emails,
  usernames, or typed values. The server host is PUBLIC and may appear.
- The Bitwarden server's own error text is not passed through, since it may carry request
  content.

Wrong-password and wrong-code failures after the first attempt are not retried (section 5). A
`v0.1.0` login typo therefore fails the whole `auth login`, which includes a long KDF and sync.

## 9. Network and cache behaviour

- `auth login`, `vault sync` and the write commands (`item create`, `item edit`, `item delete`,
  `item restore`, `item repair`, `folder create`, `folder rename`, `folder delete`) use the network.
  A write needs it, never works offline, and holds the state lock across its request and its cache
  update (section 3.18).
- The read commands (`item list`, `item get`, `item totp`, `folder list`) read the local cache,
  never sync on their own, and work offline. There is no staleness check: whatever the cache holds
  is listed. No cache is exit 14. A write never reads the cache stale on purpose either: it resolves
  its selector against the cache and lets the server refuse a stale change (`write_rejected`).
- `vault sync` refreshes the access token silently. A rejected refresh token is exit 6, and the
  cache stays readable until `auth logout`.
- A failed sync leaves the previous cache untouched: the cache is replaced by one atomic rename
  as the last step.
- Offline (exit 7) never prevents reading, locking, or unlocking.
- The cache (`vault.json`, version 3) holds the server's own cipher objects; the commands that read
  it derive the personal login items from them on every read (`local-state.md` section 3). Commands
  that change the state take the state lock and wait at most 45 seconds for it (section 3). What a
  write does to the cache, per kind of write, is `local-state.md` section 7.

## 10. Acceptance scenario

`docs/architecture/cli-acceptance.sh` is the pass condition of the `v0.1.0` epic (login, unlock,
sync, list, get, and the item's TOTP code, scripted) and, from `v0.3.0`, of the write commands
(#43 D12, #140). It is `#!/bin/sh`, POSIX, `set -eu`, with
the executable bit set. CI runs it (#39) through `tests/live/run.sh` against a throwaway
vaultwarden, once per account (`just acceptance`).

It uses `jq`, `oathtool(1)`, and `check-jsonschema` (to validate `--json` output against the
schema). The write pass also needs another client, `tests/live/other_client.py` (Python, written
without `tyr-crypto`), named by `TYR_ACC_OTHER_CLIENT`: it signs in on its own, decrypts what
`tyr` wrote, and changes an item behind `tyr`'s cache. The script takes the server URL and the
fixture values from documented environment variables, starts `tyr-agent` itself on a temporary
`TYR_AGENT_SOCK`, and stops it on exit with a `trap`. It asserts the exit code after every step,
and the `--json` output with `jq` where there is data.

Fixture preconditions (synthetic values only, `TM-LEAK-7`):

| Item | Precondition |
| :-- | :-- |
| Account | One vaultwarden account, with TOTP as its second factor |
| Folder | One folder |
| `unique` | One login item with a unique name, a password, and a TOTP seed, in the folder |
| `dup-a`, `dup-b` | Two login items with the same name and different usernames, no TOTP seed |
| `rich` | One login item with custom fields, a password history entry, `favorite` and `reprompt` |
| `blob` | One login item stored as one encrypted blob (`bitwarden-contracts.md` section 22), with a username, a password, a TOTP seed, notes and two URIs, the first with the exact match rule, in the folder. Its key is an item key on the PBKDF2 account and the user key on the Argon2id one |

The scenario is run twice: once against a PBKDF2 account and once against an Argon2id account.

Steps, in order:

1. `vault status --json` before the agent starts reports the agent unreachable (exit 0);
   `auth login` is exit 11. Still with no agent and no account, `password generate` gives the
   requested length, classes (with their minimum counts) and word count.
2. Start `tyr-agent`. `auth login` with a wrong password is exit 5. `auth login` with the right
   password and code on stdin is exit 0. `auth status` and `vault status` report logged in and
   unlocked.
3. `vault lock`; `item get --no-prompt` is exit 4; `vault unlock --password-stdin` with a wrong
   password is exit 5, with the right one exit 0. `vault unlock` with neither a terminal nor
   `--password-stdin` is exit 10.
4. `vault sync` is exit 0.
5. `item list --json` and `folder list --json` contain the fixture; `item list --name` with no
   match is exit 0 and `[]`.
6. `item get <unique> --field password` equals the fixture password (on a non-terminal it has no
   trailing newline unless `--newline` is given); the default human output does not contain it;
   `item get --json` validates against the schema.
7. `item totp <item>` equals `oathtool` for the fixture seed (retry once across a period boundary;
   no trailing newline on a non-terminal unless `--newline` is given).
8. `item get <missing>` is exit 8; `item get <duplicate>` is exit 9, and with `--username` exit 0;
   `item totp` on the item without a seed is exit 13.
   The `blob` item is read like any login (#177): `item list`, `item get` (human, `--json` and
   every `--field`), `item totp`, and selection by each of its URIs.
9. `folder create`, then `folder rename`.
10. `item create` three times: with the password, TOTP secret and notes on stdin lines, with
    `--generate`, and with `--stdin-json` and a URI match rule. `item get` of each.
11. The other client decrypts the three items and the folder to the supplied values; the generated
    password is the one `item get` printed.
12. `item edit`: every editable field set once (name, username, folder, an added URI, password,
    TOTP secret, notes), then `--generate`, the six `--clear-*` flags, and a `--stdin-json` edit
    that adds a URI with a match rule. The other client decrypts each result.
13. Round trip: after `item edit` of the rich item's password, the other client finds the custom
    fields, `favorite`, `reprompt`, the item key and the earlier history entry unchanged byte for
    byte, the old password's cipherstring moved into the history, and all of them decrypting. The
    seeded URIs keep their `uri` and `match` and gain the correct `uriChecksum`.
14. Conflict: the other client renames an item behind `tyr`'s cache; `item edit` of it is exit 20
    (`write_rejected`), the server's item is untouched, and after `vault sync` the same edit
    succeeds.
15. `item delete`, `item list --trash`, `item restore`, then `item delete --permanent` of an item
    in the vault and of one in the trash. The other client finds the purged items gone.
    On the `blob` item, `item edit` (`--set-folder` included) is exit 19 (`read_only_format`) and
    the server's object is untouched; `item delete`, `item restore` and `item delete --permanent`
    succeed, the other client finding `data` and `key` unchanged byte for byte, then the item gone.
16. `folder delete`; the other client finds the folder gone and its item without one.
17. `auth logout`; `item list` is exit 3.
18. Nothing written to stderr, by `tyr` or by the agent, holds the master password or an item
    secret the script supplied or generated.

Every `--json` output of a step is validated against the schema.

Not covered by the script, and left to the feature issues: exit 6 (session expired), exit 7
(server unreachable), exit 12 (version mismatch), and for the writes a rate limit, an unknown
outcome (exit 21), the refusals of an organization item and of an unsupported TOTP secret, and the
terminal prompts of the item secrets.

The vaultwarden instance is seeded by `tests/live/seed.py` (#87) and the script runs in the
`CLI Acceptance` CI job (#39). It takes a per-run `XDG_STATE_HOME`, and its account login code is
always one the server has not seen (`TYR_ACC_TOTP_LAST_STEP`).

## 11. Non-goals and follow-ups

Not in `v0.1.0`. Each was a follow-up for #16; what has shipped since says so:

- Pinentry: done after `v0.1.0` (#46), [section 5](#5-prompting-and-non-interactive-use) and
  [`pinentry-protocol.md`](pinentry-protocol.md). Not done: searching `PATH`, a default pinentry,
  the email through pinentry, a fallback to the terminal, retries at `auth login`.
- A URL as the `<item>` argument, with Bitwarden's URI match rules, and the `--uri` narrowing
  flag: done after `v0.1.0` (#47), [section 6](#6-item-selection-and-ambiguity). Equivalent domains
  are the follow-up #104.
- An interactive picker on ambiguity, and fuzzy matching: done in `v0.3.0` (#49), opt-in through
  the configuration, [section 6.1](#61-picker-and-fuzzy-matching). Not done: a typing filter, mouse
  support, an external picker program, typo tolerance.
- A `config` noun and a user-edited configuration file: done after `v0.1.0` (#48), [section
  13](#13-the-configuration-file).
- Shipped systemd or launchd units, socket activation, and a `tyr` command that starts or stops
  the agent.
- Shell completions, man pages, clipboard support, command aliases, a pager.
- Custom fields on items, multi-account, Windows.
- Done in `v0.3.0`: the write commands (#132, sections 3.18 to 3.26). Not in `v0.3.0` and left as
  follow-ups: a guided field-by-field dialogue (a wizard) for `item create` and `item edit`
  (#157, Backlog); removing or changing one stored URI; a per-URI match-rule flag and `regex` on
  write; options of `--generate`; a repeat-password prompt; an automatic retry after a rejected
  write; a sync after an unknown outcome; `--allow-duplicate` and `--force`; a confirmation prompt;
  an edit of a blob cipher, and writing new ciphers as blobs.
- Generating the JSON schema from Rust types.

Risks:

- First use takes two steps the user must discover; exit 11 and its message are the only guide.
- A script without a terminal opens a dialog on a locked vault once pinentry is configured, unless
  it passes `--no-prompt`.
- A read command that prompts on a locked vault can surprise a script that has a controlling
  terminal; such scripts must pass `--no-prompt`.
- Ambiguity errors show only IDs, so a human needs a second command.
- The schema precedes the code, so the first feature issue may find a field it cannot produce.
- A write the server accepted can be followed by a failed cache update (a warning, exit 0), and a
  write with no usable answer can have been applied (`outcome_unknown`, exit 21): a repeated
  create then duplicates. A rejected write holds the state lock across two requests (the write and
  its sync), so a waiting command can meet `state_busy`. The three input paths of `item create`
  and `item edit` must keep one validation (3.19).
- One attempt at `auth login` and under `--password-stdin` means a typo in the master password
  fails the whole command.

## 12. What other documents own, and references

| Topic | Owner |
| :-- | :-- |
| Socket path, framing, request set, agent lifecycle | #5 (`ipc-contract.md`) |
| Redaction classes, secret channels, file permissions, default idle timeout | #6 (`threat-model.md`) |
| Crate names and where the CLI code lives | #14 |
| Endpoints, KDF parameters, TOTP parameter parsing, whether logout calls the server | #15 |
| Feature issues, acceptance-test issue, follow-ups for the non-goals | #16 |
| `just check`, CI, dev shell packages, a schema gate | #9 and #11 |
| The configuration file, its keys and the `config` noun | #48 (section 13) |
| Pinentry: resolution, check, protocol, exit 17 | #46 (`pinentry-protocol.md`) |
| The write commands, their errors and the cache rules after a write | #132 (sections 3.18 to 3.26, 8; `local-state.md` section 7) |

The CLI nouns map to the glossary in `docs/architecture/bounded-contexts.md` (#14) without
changing it:

- `auth login` and `auth logout` are the commands for sign-in and sign-out (Identity). The glossary
  leaves the command name to this document and reserves "login" for the item type; here "login"
  appears as a command verb and in `login item` only in that sense.
- `vault unlock` and `vault lock` act on the Keyring's locked and unlocked state, and `vault sync`
  and `vault status` on the Vault's snapshot. The `vault` noun covers both because the user thinks
  of one thing, the local vault; the contexts stay an internal split.
- `item`, `folder`, and `item totp` (the item TOTP code) use the glossary terms as written; so do
  the write verbs (`create`, `edit`, `delete`, `restore`, `rename`).

No glossary row changes in this PR.

References:

- `docs/architecture/ipc-contract.md`, sections 2, 3, 5, 7, 8.
- `docs/architecture/threat-model.md`: `TM-MEM-2`, `TM-MEM-3`, `TM-MEM-4`, `TM-MEM-5`,
  `TM-DISK-3`, `TM-LEAK-1`, `TM-LEAK-2`, `TM-LEAK-4`, `TM-LEAK-5`, `TM-LEAK-6`, `TM-LEAK-7`,
  `TM-ACTOR-8`, and section 12.
- Command Line Interface Guidelines, <https://clig.dev>: stdout versus stderr, machine-readable
  output, prompting.
- POSIX Utility Conventions, Base Definitions, chapter 12.
- The `gh` CLI manual, <https://cli.github.com/manual/>: the noun-verb precedent.
- `docker login` documentation, `--password-stdin`: the precedent for the stdin flag.
- <https://no-color.org>: `NO_COLOR`.
- JSON Schema draft 2020-12, <https://json-schema.org/draft/2020-12>, and RFC 8259.
- RFC 6238, TOTP: Time-Based One-Time Password Algorithm.
- `sysexits(3)`, Linux manual page: why its codes are not used.
- `systemd.service(5)` and `launchd.plist(5)`: the example units.
- `oathtool(1)`: used by the acceptance script.
- `rbw` and the Bitwarden CLI help: behavioural contrast only; no command compatibility and no
  copied text.

## 13. The configuration file

Added by #48. It is the home of the opt-in settings of `tyr`. It is user-authored and holds no
secret; it is not state ([`local-state.md`](local-state.md)).

### 13.1 Location and readers

- The file is `$XDG_CONFIG_HOME/tyr/config.toml`, else `$HOME/.config/tyr/config.toml`, on Linux
  and macOS alike. An empty or relative variable counts as unset. No flag and no `TYR_*` variable
  moves it.
- TOML, UTF-8, at most 64 KiB. Keys are `snake_case` inside tables; on the command line a key is
  written dotted (`cli.log_level`).
- Only `tyr` reads it. `tyr-agent` never does and does not depend on the crate that does.
- The writers are the person and `tyr config set` / `tyr config unset`.
- An absent directory or file is not an error: every key has its default.
- It holds no secret. The path is PRIVATE like the state paths (`TM-LEAK-2`): `tyr config path`
  prints it, it is logged at debug level only, and no error or warning carries it. Values read
  from the file are never echoed in an error or a warning.

### 13.2 Keys

| Key | Type | Values | Default | Environment |
| :-- | :-- | :-- | :-- | :-- |
| `cli.default_uri_match` | string | `domain`, `host`, `starts_with`, `exact`, `never` | `domain` | none |
| `cli.fuzzy_match` | boolean | `true`, `false` | `false` | none |
| `cli.log_level` | string | `error`, `warn`, `info`, `debug`, `trace` | `warn` | `TYR_LOG` |
| `cli.picker` | boolean | `true`, `false` | `false` | none |
| `pinentry.args` | array of strings | at most 32 strings, none with a NUL byte | `[]` | none |
| `pinentry.program` | string | an absolute path: starts with `/`, no NUL byte | unset (no pinentry) | none |

- `cli.default_uri_match` is the rule of a URI that has none of its own ([section
  6](#6-item-selection-and-ambiguity)); it has no environment variable and no `regex` value, because
  a pattern needs a URI to be the pattern.
- Precedence: the environment variable, then the file, then the default. `TYR_LOG` behaves as in
  `v0.1.0` in every other respect: a set but invalid value gives the default of the file or the
  built-in one, and one warning.
- The `cli` table is for settings of the `tyr` binary, so that a later `agent` table is
  unambiguous.
- `cli.picker` and `cli.fuzzy_match` ([section 6.1](#61-picker-and-fuzzy-matching)) are TOML
  booleans in the file (a string is `config_invalid`), `true` or `false` in `config set`, and JSON
  booleans under `--json`.
- `pinentry.program` is the program that asks for the master password and the TOTP code. It is
  used as written: no `PATH` search, no bare name, no environment override. When it is unset
  `tyr` prompts on the terminal. `pinentry.args` are fixed arguments appended after it and are
  ignored while it is unset. Both values are PRIVATE like the path (`TM-LEAK-2`): never in an
  error or a warning. Reading checks the syntax only; the program is checked when a prompt needs
  it ([`pinentry-protocol.md`](pinentry-protocol.md) section 3). A value of the wrong type, a
  `pinentry.program` that is not an absolute path, or `pinentry.args` that is not an array of at
  most 32 strings is `config_invalid`.
- `config set pinentry.program` rejects a value that is not an absolute path (exit 2) and does not
  look for the file.

### 13.3 Reading (`TM-DISK-10`)

- The `tyr` directory: a symbolic link is followed; the result must be a directory owned by the
  user or by root with no group or other write bit. The file: opened following symbolic links,
  then checked on the open file: a regular file, owned by the user or by root, with no group or
  other write bit. Readable by anyone is fine. Parents are not checked, with one exception: when a
  symbolic link is followed, for the `tyr` directory or for the file, the directory that holds the
  resolved target MUST be owned by the user or by root with no group or other write bit, or be a
  sticky directory owned by the user or by root (such as `/nix/store`, where others cannot remove
  or rename what they do not own, so a link into it cannot be swapped). Without a link nothing
  more is checked. This closes the swap by another user of a file that names a program to run
  (`TM-ACTOR-8`).
- Failing this is **unsafe** (`config_unsafe`). Not UTF-8, not TOML, over 64 KiB, unreadable, a
  known key of the wrong type or outside its set, a known table that is not a table, or no usable
  `XDG_CONFIG_HOME` and `HOME` is **invalid** (`config_invalid`).
- An **unknown key or table** is not an error: one warning on stderr per unknown key (for an
  unknown table, the table name), control characters printed as `?`, a JSON line under `--json`.
  It is ignored, so one file works across `tyr` versions.

### 13.4 Which commands load it

- Every command, except `tyr vault lock` (nothing on disk can prevent locking), `tyr config path`
  and `tyr password generate` (it reads nothing from the user's files). `--help` and `--version` do
  not load it.
- Order: usage (2), then the configuration (16), then the order of the command. An unsafe or
  invalid file stops the command before anything else is read, sent or asked; there is no fallback
  to the defaults.
- The log level is read once more, silently and best effort, before the command runs, because
  logging starts first; a file that cannot be read then only means "no level from the file", and
  the command reports the error after usage as above. That read also happens for `vault lock`,
  which ignores its result.

### 13.5 The effective value

`config list` and `config get` report what `tyr` uses, after the precedence of 13.2, with the
`source`: `default`, `file` or `env`.

### 13.6 Writing

- `config set` and `config unset` edit the file in place with a format-preserving editor:
  comments, order, spacing and unknown keys of everything untouched survive.
- A missing `tyr` directory is created with mode `0700` exactly (parents with the default mode); a
  new file is `0600`; an existing file keeps its mode.
- Stricter than reading: neither the directory nor the file may be a symbolic link, both must be
  owned by the user (not root) with no group or other write bit. Otherwise `config_unsafe`, with
  the message "managed outside tyr", and nothing is written. An invalid file is never rewritten
  (`config_invalid`).
- Atomic (`TM-DISK-6`): `.config.toml.tmp.<pid>` in the same directory, created with `create_new`,
  written, `fsync`ed, renamed over the file, then the directory is `fsync`ed (best effort). On
  failure the temporary file is removed and the old file is untouched. Another failure (full
  disk, `EACCES`) is `internal`, exit 1.
- There is no lock: two concurrent writers are last writer wins.

### 13.7 Non-goals

`tyr-agent` reading the file; an `agent` table; a `--config` flag or `TYR_CONFIG`; a system-wide
file; includes; profiles; `config edit`, `config reset`; moving the account settings out of
`account.json`; a `version` field.
