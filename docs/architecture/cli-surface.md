# CLI surface

## 1. Purpose, scope, and status

This document defines the `tyr` command-line surface (written for `v0.1.0`, extended by later
milestones): the grammar, every command and
flag, the output formats, the exit codes, how the user starts `tyr-agent`, how secrets are
prompted for, and the scripted acceptance scenario. It contains no code; examples use synthetic
values only (`TM-LEAK-7`), and nothing is copied from `bitwarden/clients`, `vaultwarden`,
`bitwarden/sdk-internal`, or `rbw`.

Status: current through `v0.5.0` (section 16). Since `v0.4.0` (#44, designed in #192 and #66) the
agent runs the use cases and the CLI prompts and prints. What a person or a script notices of that
is [section 15](#15-what-changes-in-v040-for-a-person-or-a-script). The JSON output is a
compatibility contract since `v0.1.0` ([section 7](#7-output)).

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
| `local-state.md` | The state directory, the account, session and cache files, which the agent alone reads and writes from `v0.4.0`, and what serialises its changes (section 6) |
| `ipc-contract.md` | Protocol 2: the request each command sends to the agent, its answer, its errors and its time bound |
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
| The agent move of `v0.4.0` (#192): every command restated, the agent rule, the status, the errors, the network, background sync, the `agent` table, starting the agent | 3, 4, 8, 9, 13, 15 |
| Profiles (#66) | 3.27, 13.9, 14 |

Where this document decides something the issue did not state, the text says "decided here".

## 2. Grammar and the naming rule

Every command is `tyr <noun> <verb> [arguments] [flags]`. There are no bare top-level verbs and no
aliases. `gh` (`gh pr list`, `gh issue view`) is the precedent for the noun-verb shape.

Nouns in `v0.1.0`:

| Noun | What the user thinks about |
| :-- | :-- |
| `auth` | The server identity and the tokens: log in, log out, who am I, which profiles (`list`, #66) |
| `vault` | The local key and the cache: lock, unlock, sync, state |
| `item` | A login item (`v0.3.0` adds `create`, `edit`, `delete` and `restore`, section 3.18) |
| `folder` | A folder (`v0.3.0` adds `create`, `rename` and `delete`) |
| `config` | The user-edited configuration file (added after `v0.1.0`, [section 13](#13-the-configuration-file)) |
| `password` | A generated password or passphrase (added in `v0.3.0`, [section 3.17](#317-tyr-password-generate)) |
| `completion` | The completion script of a shell (`v0.5.0`, [section 3.29](#329-tyr-completion-generate-shell)) |
| `man` | The man pages (`v0.5.0`, [section 3.30](#330-tyr-man-generate-dir)) |
| `agent` | The running agent and its service units (`v0.5.0`, [section 3.31](#331-tyr-agent)) |

Naming rule for later milestones:

- A new capability is a new verb on an existing noun (`item create`) or a new noun (`ssh`).
- An existing command is never renamed, and a noun is never reused for a different thing.
- Nouns are singular. Verbs are lower-case single words. Flags are long, `--kebab-case`. There are
  no single-letter flags, so POSIX Utility Conventions (Base Definitions, chapter 12) apply only
  to the long-option form: `--flag value` and `--flag=value`, with `--` ending options.
- Nouns describe what the user thinks about, not the process layout. `agent` is not a CLI noun in
  `v0.1.0`; `v0.5.0` adds it for the one process a person has to think about, the agent they start
  ([section 3.31](#331-tyr-agent)).

Binaries: `tyr` is the CLI and `tyr-agent` is the agent (`ipc-contract.md` section 2). Command
names are lower-case ASCII and stable once released.

Global flags on every `tyr` command: `--json`, `--no-prompt`, `--help`, `--version`, and, from
`v0.4.0`, `--profile <NAME>` ([section 14](#14-profiles)).

Environment variables `tyr` reads: `TYR_AGENT_SOCK` (the socket path rule in `ipc-contract.md`
section 3, which also reads `XDG_RUNTIME_DIR`), `XDG_STATE_HOME` and `HOME` (the state directory
of `local-state.md`), `XDG_CONFIG_HOME` and `HOME` (the configuration file, [section
13](#13-the-configuration-file)), `TYR_LOG` (the log level: `error`, `warn`, `info`,
`debug` or `trace`; default `warn`; logs go to stderr only), `TYR_PROFILE` (the profile,
[section 14](#14-profiles)), `NO_COLOR`, and, only to pass them on
to a configured pinentry, `TERM`, `LC_ALL`, `LC_CTYPE`, `LC_MESSAGES` and `LANG`
([`pinentry-protocol.md`](pinentry-protocol.md)). No other variable
changes `tyr`'s behaviour. From `v0.4.0` `tyr` no longer opens the state directory: `XDG_STATE_HOME`
and `HOME` name it for `tyr-agent` ([section 4](#4-starting-the-agent)). The only configuration
file is the one of section 13; from `v0.4.0` `tyr-agent` reads it too, once at start.

## 3. Command reference

Common to every command below: exit code 0 on success; the error exit codes in
[section 8](#8-errors); `--json` replaces human output with one JSON document
([section 7](#7-output)).

**The agent rule** (D13 of #44, `v0.4.0`). Every command that touches an account needs a running
`tyr-agent` and fails with exit 11 when none answers and with exit 12 when it speaks another
protocol version: the `auth`, `vault`, `item` and `folder` nouns, all of them, `vault sync`,
`vault status`, `auth status` and `auth logout` included, which needed none until `v0.3.0`. From
`v0.6.0` the `ssh` noun is such a noun too, `ssh socket` excepted, which works alone. No
command but `tyr agent start` and `tyr agent restart` starts the agent. The `agent` noun works
without one, and six other things work alone: `tyr password generate`, the `config` noun, `tyr
completion generate`, `tyr man generate`, `--help` and `--version`. The CLI opens nothing in the
state directory and makes no request to the server; it asks the agent (`ipc-contract.md` section 6)
and prints the answer.

**Check order** for the commands that need the agent (decided here, replacing the order of
`v0.3.0`): usage (2); then the configuration (16, [section 13](#13-the-configuration-file)); then
the agent (11, 12), before any input is read; then, decided by the agent and in this order, the
state (22), not logged in (3), the cache (`not_synced`, 14, for the commands that read it), locked
(4, or a prompt), then the operation's own errors. A command run with no agent therefore answers
11 where `v0.3.0` answered 3, 14 or 22. The write commands have their own, longer order
([section 3.18](#318-the-write-commands-in-common)). An unsafe socket location prints the warning
of section 3.7 and is exit 11.

**Profiles** (#66). Every command of this section acts on one profile, `default` unless
`--profile` or `TYR_PROFILE` names another ([section 14](#14-profiles)); the text below says "the
account" for the account of that profile.

**No state lock in the CLI.** The state lock of `v0.3.0` (`TM-DISK-11`) is the agent's business
from `v0.4.0` (`local-state.md` section 6). What is left of it at the command line is exit 18
(`state_busy`), and only for `vault sync` and the write commands: the agent runs the syncs and the
writes of one profile one at a time, and one that waited 45 seconds behind another gives up having
changed nothing. `auth login`, `auth logout`, every unlock and every read no longer answer 18.

**Waiting.** A command that makes the agent use the network (`auth login`, `vault sync`, the write
commands) prints nothing for 5 seconds; after that, once, `waiting for the server...` on stderr,
only when stderr is a terminal and never under `--json`. The agent bounds the work and answers
with a real outcome (`ipc-contract.md` section 8.2). When the CLI loses the agent instead (the
agent exited, or 300 seconds passed), a write command whose request was already sent is exit 21
(`outcome_unknown`) and every other command is exit 11.

| Command | Purpose | Flags and arguments |
| :-- | :-- | :-- |
| `tyr auth login` | Log in, unlock, and run the first sync | `--server <URL>`, `--email <ADDR>`, `--ca-file <PATH>`, `--password-stdin` |
| `tyr auth logout` | Lock, delete the refresh token and the cache; keep server, email, device identifier | `--all` |
| `tyr auth status` | Show whether an account is logged in, with server and email | none |
| `tyr auth list` | List the profiles ([section 3.27](#327-tyr-auth-list)) | none |
| `tyr vault unlock` | Give the master password to the agent | `--password-stdin` |
| `tyr vault lock` | Drop the key in the agent | `--all` |
| `tyr vault sync` | Have the agent fetch the vault and replace the cache | none |
| `tyr vault status` | Show locked or unlocked, the idle timeout, the last sync, the background sync and the notification channel | none |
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
| `tyr completion generate <shell>` | Print the completion script of `bash`, `zsh` or `fish` | none |
| `tyr man generate <dir>` | Write the man pages into a directory | none |
| `tyr ssh list` | List the SSH keys the agent can serve (`v0.6.0`) | `--folder <NAME or ID>`, `--name <NAME>` |
| `tyr ssh public-key <item>` | Print one public key (`v0.6.0`) | `--folder <NAME or ID>` |
| `tyr ssh socket` | Print the SSH socket path of the profile (`v0.6.0`) | none |
| `tyr ssh generate <name>` | Create a new SSH key item (`v0.6.0`) | `--type <ed25519 or rsa>`, `--folder <NAME or ID>` |
| `tyr ssh import <name> [<file>]` | Create an SSH key item from a private key (`v0.6.0`) | `--folder <NAME or ID>`, `--passphrase-stdin` |
| `tyr agent start` | Start the agent | none ([section 3.31](#331-tyr-agent)) |
| `tyr agent stop` | Stop the agent | none |
| `tyr agent restart` | Stop it, then start it | none |
| `tyr agent status` | Whether it runs, its version and its units | none |
| `tyr agent install` | Write and enable the service units | `--force` |
| `tyr agent uninstall` | Stop, disable and remove them | `--force` |
| `tyr-agent` | Run the agent in the foreground | none ([section 4](#4-starting-the-agent)) |

### 3.1 `tyr auth login`

Synopsis: `tyr auth login [--server <URL>] [--email <ADDR>] [--ca-file <PATH>] [--password-stdin]`.

- Ends with the account logged in, the vault unlocked, and the first sync done. It prompts for the
  master password once, and for the second-factor code when the server asks for one.
  The document is `{"logged_in": true, "state": "unlocked", "items": N, "folders": N,
  "synced_at": "..."}` and the human line is `logged in as <email>, 3 items, 1 folder`.
- The CLI prompts; the agent signs in: it talks to the server, runs every KDF, writes the session
  and holds the key (`ipc-contract.md` section 6.7, D4 of #44). An absent agent is exit 11 and the
  message names `tyr agent start` as the command to run.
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
  bundled roots (`TM-NET-4`), for a server behind a private CA. The CLI makes the path absolute;
  the agent reads the file and stores the path with the account. A missing or unusable file is
  exit 2 with `--ca-file must be a PEM file with at least one certificate. Run: tyr auth login
  --help`; a later command that finds the stored file unusable reports the certificate error of
  [section 8](#8-errors). The agent reads it with its own working directory and environment, which
  is why the path crosses absolute.
- **Reuse.** The stored server, email and CA file are reused when the flag is absent. When the
  command line names a server, the CA file is exactly what the command line says (none if absent),
  so a new server never inherits the old one's CA; without `--server`, `--ca-file` replaces the
  stored one, and an absent flag keeps it. The agent applies this rule.
- **Check order** after usage and the configuration: the agent (exit 11 or 12, before any input
  is read); then one `sign-in` request with `check` and no password, in which the agent decides,
  in this order: the state (22); a session that exists (`already_logged_in`); the profile limit;
  the server (exit 2 with `--server is required on the first login. Run: tyr auth login --help`,
  or the `https` message); the email (a missing one is then asked on the terminal, or is exit 10,
  and the check is sent again); the CA file. Then the password prompt; then `sign-in`; then, when
  the server wants a second factor, the code prompt and a second `sign-in` with the password and
  the code (the agent keeps nothing in between, so the KDF runs once more); then the first sync,
  inside that request.
- Two logins at once cannot overwrite each other: the agent checks again that no session exists
  when it writes one, and the second login is `already_logged_in` (`local-state.md` section 6).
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
- Exit codes: 2, 5, 7, 10, 11, 12, 17, 22, 130, 1.
- JSON: `auth_login`.

```console
$ tyr auth login --server https://vault.example.test --email user@example.test
Master password (default):
Two-factor code (default):
logged in as user@example.test, 3 items, 1 folder
```

### 3.2 `tyr auth logout`

Synopsis: `tyr auth logout [--all]`.

- Local only: no server call (whether the server is told is #15's question). It follows `TM-MEM-4`:
  lock, delete the refresh token file and the cached vault, drop the access token, keep the
  server URL, the email, and the device identifier.
- **It needs the agent** (D13 of #44; until `v0.3.0` it did not): the agent is the only process
  that opens the state directory. With no agent it is exit 11 and nothing is deleted; a person
  whose agent cannot start logs out by starting one, or by removing the state directory.
- Logging out when not logged in is exit 3.
- One `sign-out` request (`ipc-contract.md` section 6.8). The agent drops the key at once, stops
  the background sync and the notification connection of the profile, forgets the tokens, deletes
  the cache and deletes the session file last (`local-state.md`, #193). **It never waits**: a sync
  or a write in flight sends nothing more and writes nothing more, and its own command ends as
  `not_logged_in`, or as `outcome_unknown` when its change was already on its way to the server
  ([section 8](#8-errors)). It is never exit 18.
- An error while deleting stops there: the agent holds no key, the disk may still say "logged
  in", the command is exit 1 and can be run again.
- `--all` logs out every profile that is logged in ([section 14](#14-profiles)). It is exclusive
  with `--profile` (exit 2). Every key is dropped first, then every profile that can be signed out
  is. When a profile cannot be read, or `profiles` or the state directory cannot be used, it then
  exits 22: exit 0 means that no profile the agent holds has a token on disk. Exit 3 is only when
  every profile could be read and none has a session. The output is that of one logout.
- Exit codes: 2, 3, 11, 12, 22, 1. JSON: `auth_logout`.

### 3.3 `tyr auth status`

- Asks the agent (`account`, `ipc-contract.md` section 6.5); no network. Prints whether an account
  is logged in, with the server and email. After `auth logout` it reports `logged_in` false and
  still shows the kept server and email; before the first login they are null.
- Exit 0 whenever the agent can read the state. An unsafe or unreadable state (`local-state.md`
  section 5) is exit 22; no agent is exit 11. JSON: `auth_status`.
- Exit codes: 11, 12, 22, 1.

### 3.4 `tyr vault unlock`

- Sends the master password to the agent, which reads the session, runs the KDF and holds the
  user key. Prompts through the configured pinentry, else on the terminal, or reads line 1 of
  stdin under `--password-stdin`.
- It always asks and sends, also when the agent is already unlocked: the agent verifies the
  password, replaces the key and restarts the idle timer (`ipc-contract.md` section 6.9). A wrong
  password on an unlocked agent is exit 5 and the agent keeps the old key.
- Check order after usage and the configuration: the agent (exit 11 or 12, before any input is
  read); then one `status` request: an unsafe or unreadable state is exit 22 and no session is
  `not_logged_in`; it also gives the account stamp; then the password; then, for each attempt, one
  `unlock` request with the password and the stamp, up to 3 attempts in total when a wrong
  password is asked again ([section 5](#5-prompting-and-non-interactive-use)). `tyr` never starts
  the agent.
- **The account stamp.** The agent refuses an `unlock` whose stamp is not the account's current
  one, before it tries the password: `not_logged_in` (exit 3) with the message `tyr: the account
  changed while the prompt was open. Run: tyr auth login`. A prompt that spanned a logout, or a
  logout and a login to another account, therefore hands over nothing. This holds for the unlock
  of a read and of a write command too.
- The agent uses the email, the KDF parameters and the protected key of its own session: the
  command works offline and writes nothing to disk. It never waits behind a sync or a write.
- Exit codes: 2, 3, 5, 10, 11, 12, 17, 22, 130, 1. JSON: `vault_unlock`.

### 3.5 `tyr vault lock`

Synopsis: `tyr vault lock [--all]`.

- Drops the key in the agent (`TM-MEM-3`). It succeeds when already locked. The account stays
  logged in and its background sync goes on: locked means no key, not no traffic
  ([section 9](#9-network-and-cache-behaviour)).
- Needs the agent: no agent is exit 11, because a lock that reported success without reaching an
  agent could hide a wrong `TYR_AGENT_SOCK`. An unsafe socket location prints the warning of
  section 3.7, then exit 11.
- Nothing can delay or prevent it: the agent reads no state for it and never queues it behind a
  network or a disk operation (`TM-MEM-14`), so it works logged out and with an unsafe or
  unreadable state. A command in flight that still needs the key ends with exit 4.
- `--all` drops the key of every profile in one request ([section 14](#14-profiles)). It is
  exclusive with `--profile` (exit 2). A screen-lock or suspend hook should run `tyr vault lock
  --all`. The output is that of one lock.
- A lock that names a profile the agent does not hold is exit 3 (`not_logged_in`), so that a
  mistyped name never reports `locked`. `default`, a profile the agent holds, signed out or with a
  state it cannot read included, and `--all` always succeed.
- It loads no configuration file ([section 13.4](#134-which-commands-load-it)).
- Exit codes: 2, 3, 11, 12, 1. JSON: `vault_lock`.

### 3.6 `tyr vault sync`

- Asks the agent to fetch the vault and replace the cache (`sync`, `ipc-contract.md` section
  6.11). It needs the network and the stored account, not the user key: it works on a locked
  vault. It reports as in `v0.3.0`.
- It is the same sync the agent runs on its timer and on a notification (D6 of #44): one code path
  and one cache rule.
- **A sync already running** (P4 of #192): when the agent is syncing this profile, in the
  background or for another command, the command joins that run and reports its result. It does
  not start a second download; the run may have fetched just before a change made elsewhere, and
  running the command again fetches anew.
- **Behind a write**: the command waits for the write to end. When it has waited 45 seconds it is
  exit 18 with nothing changed.
- The agent refreshes the access token silently. A rejected refresh token is exit 6. A failed sync
  leaves the previous cache untouched. A `401` on `/sync` refreshes once more and retries once; a
  second `401` is `sync_failed`.
- The sync is accepted only when the server's `profile.key` equals the session's protected key
  (compared as wire text). A different, missing or unparsable key is `session_expired`, exit 6;
  the session file and the cache are kept, and the background sync stops until the next login.
- A logout while the sync runs ends it with `not_logged_in`, exit 3.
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
- Exit codes: 3, 6, 7, 11, 12, 18, 22, 1. JSON: `vault_sync`.

### 3.7 `tyr vault status`

- Asks the agent (`status`, `ipc-contract.md` section 6.4) and reports, for the selected profile
  ([section 14](#14-profiles)): its name, locked or
  unlocked, the idle timeout, the last sync, the background sync and the notification channel
  (D8 of #44). It needs no key and no network, and works logged out.
- `profile` is the name `--profile` or `TYR_PROFILE` selected, else `default`. `tyr` fills it in
  from the selection (#243).
- **It needs the agent** (D13): with none it is exit 11, and with one of another protocol version
  exit 12, where `v0.3.0` printed `unreachable` and `incompatible` with exit 0. The `agent` field
  of the document is gone (P7 of #192): a reachable agent is the only case left to print.
- `last_sync` is the time of the last successful sync of any kind (the `synced_at` of the cache),
  RFC 3339 UTC, or `null` when there is no cache.
- `background_sync` has `state`, `last_success` and `last_failure`:
  - `state` is `on`, `off` (`agent.sync.enabled` is `false`, or nobody is logged in) or `stopped`
    (the server rejected the session; it stays stopped until the next `tyr auth login`);
  - `last_success` is the time of the last successful background sync, or `null`;
  - `last_failure` is `null`, or the time (`at`) and the `kind` of the last failed one. `kind` is
    the `code` the same failure gives `tyr vault sync`: `server_unreachable`, `rate_limited`,
    `sync_failed`, `session_expired`, `state_unsafe`, `state_unreadable` or `internal`.
  - Both times are kept in the agent's memory: `null` after the agent restarts and after a login.
    A failure stays reported after a later success; compare the two times.
- `notifications` is `off` (`agent.notifications.enabled` is `false`, nobody is logged in, or
  the server rejected the session),
  `connecting`, `connected` or `unavailable` (the last attempt failed and the agent is retrying;
  the periodic sync keeps the vault fresh meanwhile).
- A background failure shows here and in `tyr auth list`
  ([section 3.27](#327-tyr-auth-list)): the read commands stay silent and serve the cache
  ([section 9](#9-network-and-cache-behaviour)).
- **The two can differ.** `last failure` here is the last failed background run, and stays after a
  later success. `tyr auth list` shows whether the sync is failing now, so it may show nothing for
  a profile whose `tyr vault status` still prints a failure that a later sync has made good.
- Human output, one `label: value` line each, in this order: `profile`, `state`,
  `idle timeout` (as a duration, `15m`), `last sync` (the time, or `never`),
  `background sync` (`on`, `off` or `stopped`, then `, last failure <time> (<kind>)` when there is
  one) and `notifications`.
- An unsafe or unreadable state is exit 22. It does not restart the idle timer.
- When the socket directory or file fails the safety check (`TM-SOCK-9`), `tyr` does not connect,
  prints one warning line on stderr that names the directory, and is exit 11. A missing directory
  or socket file is exit 11 with no warning.
- Exit codes: 11, 12, 22, 1. JSON: `vault_status`.

```console
$ tyr vault status
profile: default
state: unlocked
idle timeout: 15m
last sync: 2026-01-15T10:30:00Z
background sync: on, last failure 2026-01-15T09:30:04Z (server_unreachable)
notifications: connected
```

### 3.8 `tyr item list`

- Lists login items from the agent's cache: ID, name, username, folder. The cache holds the
  server's own cipher objects; the items listed are the read view derived from them
  (`local-state.md` section 3): the personal, untrashed login items. The agent selects, decrypts
  names and usernames and answers the rows (`item-list`, `ipc-contract.md` section 6.12). Nothing
  else is decrypted: no password, TOTP seed or notes, and a URI only under `--uri`.
- From `v0.6.0` personal, untrashed SSH key items are listed too, with an empty username, no URI
  (`--uri` never keeps one) and, under `--json`, `type` `ssh_key` (a login has `login`). The item
  counts of `auth login` and `vault sync` include them.
- Check order, after usage and the configuration: (1) the agent: 11 or 12 (never started by
  `tyr`); (2) the `item-list` request, in which the agent decides, in this order: an unsafe or
  unreadable state is exit 22, no session is `not_logged_in` (3), no cache, or one of version 1 or
  2, is `not_synced` (14), a locked vault is `locked`; (3) on `locked`, when a prompt is possible
  ([section 5](#5-prompting-and-non-interactive-use)), the master password is asked, the vault is
  unlocked (up to 3 attempts, section 3.4) and the request is sent again; otherwise exit 4; (4)
  the output. These steps run also when the cache holds nothing to decrypt, so the exit code never
  depends on the content of the vault. A `locked` answer to the request sent after the unlock (the
  idle timer fired in between) is exit 4 with no second prompt.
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
  with the two flags above. It is the only flag that makes `item list` decrypt URIs. The CLI sends
  the value and its `cli.default_uri_match` in the request, since the agent does not read the
  `cli` table. An empty value matches nothing. URIs that could not be decrypted are not matched
  and are counted in one warning on stderr: `N URIs could not be decrypted and were not checked`.
- Order: by lower-cased name, then the name as stored, then username (none first), then ID.
- Damaged entries: an item whose item key, name or username cannot be decrypted is left out; a
  folder whose name cannot be decrypted is not named (its items stay listed with `folder: null`
  and `--folder <ID>` still selects them). Exit 0 with one warning on stderr per kind, with the
  count only: `N items could not be decrypted and were left out`, `N folders could not be
  decrypted and were left out`. The counts are of the whole cache, before the filters. When
  nothing could be decrypted at all (typically the agent holds another account's key) the
  command is exit 1 `internal` with an empty stdout.
- **A large vault** is listed completely: the agent answers in several lines of at most 1 MiB and
  the CLI prints nothing until the last arrived (`ipc-contract.md` section 4.1), so the output is
  whole or absent. The vault is read once: a sync that lands meanwhile shows in the next command.
- An empty result is exit 0: `[]` and a newline under `--json`, nothing at all in human mode.
- Human output: one line per item, no header, no padding, columns separated by two
  spaces: `<id>  <name>  <username>  <folder>`; a missing username or folder is an empty column.
  Every control character of a value is printed as `?`.
- Exit codes: 3, 4, 5, 11, 12, 14, 17, 22, 130, 2, 1. JSON: `item_list`.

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

- Check order, after usage and the configuration: (1) the agent (11, 12); (2) one `item-get`
  request (`ipc-contract.md` section 6.14) with the selector, the view and
  `cli.default_uri_match`, in which the agent decides, in this order: the state, the session, the
  cache and the key as in [section 3.8](#38-tyr-item-list) (with the same prompt and resend on
  `locked`); the selection (exit 8 or 9, or the picker's candidates); the absent check (exit 13),
  before anything of the item is decrypted; the decryption of what the view prints; (3) the
  warnings for skipped entries and unchecked URIs, written whatever the outcome; (4) the output.
  When the picker opens, the chosen item is asked for in a second request by its ID. The command
  never uses the network and never syncs.

- What the agent decrypts and answers for the chosen item, by mode (`TM-LEAK-6`: a command gets
  only what it prints; `item get` never has the TOTP secret decrypted, and `has_totp` and the
  password mask come from the stored object):

  | Mode | Decrypted for the answer | Output |
  | :-- | :-- | :-- |
  | human | the name, the username, the folder, every URI and the notes | the labelled view below |
  | `--json` | those and the password | `item_get` |
  | `--field password`, `--field notes`, `--field name`, `--field username`, `--field folder` | that field | the value |
  | `--field uri` | the first URI only | the value |
  | `--field id` | nothing | the value |

- Human output: `label: value` lines in this order, a line only for what the item has: `id`,
  `name`, `username`, `password: ********` (eight asterisks, whatever the length), `uri` (one line
  per URI), `folder`, `totp: yes` or `totp: no` (always), `notes`. Control characters print as
  `?`; in notes a line break starts a new line indented by two spaces. Only the labels may be
  painted (see the output rules, "Colour"). Always ends with a newline. The password is not
  decrypted in this mode and does not cross the socket.

- `--field <FIELD>` prints that one value and nothing else: its exact bytes, never sanitized and
  never masked, then the newline rule below. Fields: `id`, `name`, `username`, `password`, `uri`
  (the first URI), `notes`, `folder`. The TOTP secret is not a field and is never printed; the
  code comes from `item totp`.

- **SSH key items** (`v0.6.0`) are selected like logins, by ID or name; a URL or `--uri` never
  matches one. The human view is `id`, `name`, `type: ssh_key`, `public_key`, `fingerprint`,
  `private_key: ********`, `folder`, `notes`. `--field` takes `id`, `name`, `notes`, `folder` and
  three more that only an SSH key item has: `private-key`, `public-key` and `fingerprint`;
  `password`, `username` and `uri` are exit 13 on it. The JSON `item_get` of an SSH key item has
  `username` and `password` `null`, `uris` `[]`, `has_totp` `false`, `type` `ssh_key` and
  `ssh_key` with `private_key`, `public_key` and `fingerprint`. The private key follows the rules
  of a password (`TM-SSH-6`): it is decrypted only for `--json` and `--field private-key`, and no
  command writes it to a file. No re-prompt rule guards a password at the command line today, so
  none guards it.

- `--field` is exit 13 when the item has none: `username`, `password` or `notes` absent; `uri`
  with no URI; `folder` when the folder is `null` (no folder, a folder missing from the cache, or
  a folder whose name could not be decrypted).

- Damaged: when a field of the answer cannot be decrypted or is not UTF-8, the command is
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

- Exit codes: 3, 4, 5, 8, 9, 11, 12, 13, 14, 17, 22, 130, 2, 1. JSON: `item_get`, secrets
  unmasked.

### 3.10 `tyr item totp <item>`

```text
tyr item totp <item> [--username <NAME>] [--folder <NAME or ID>] [--uri <URL>] [--newline | --no-newline]
```

- Prints the current code. The code follows RFC 6238; the agent computes it from the item's TOTP
  secret (`ipc-contract.md` section 6.15), so the secret never reaches the `tyr` process. Only the
  code, the period and the remaining seconds cross the socket.
- The supported secret forms are those of `bitwarden-contracts.md`: a bare Base32 key, and
  `otpauth://totp/` with SHA1, SHA256 or SHA512, 6 to 8 digits and a period of 1 s or more, and
  `steam://` (5 characters of the Steam alphabet). Strict: a bad or out-of-range parameter is
  exit 15, never a silent default.
- Check order, after usage (`--newline` with `--no-newline`, or either with `--json`, is exit 2)
  and the configuration: (1) the agent; (2) one `item-totp` request, in which the agent decides
  as in [section 3.9](#39-tyr-item-get-item): the state, the session, the cache, the key, the
  selection (the picker's candidates and the warning for unchecked URIs included); then an item
  with no TOTP secret is exit 13; then the code.
- Mapping of the answer: `ok` is the output; `locked` is the prompt of 3.8, or exit 4;
  `totp_unsupported` is exit 15; `internal` with the detail `item_undecryptable` is exit 1 with
  that message; a timeout or closed connection is exit 11.
- Output: the code and the newline rule of [3.9](#39-tyr-item-get-item). Under `--json` the
  `item_totp` document and a newline. `remaining_secs` runs from `period` down to 1. `code` is 6
  to 8 digits, or 5 characters of the Steam alphabet for a `steam://` secret. The code is SECRET:
  never logged, never on stderr.
- Exit codes: 3, 4, 5, 8, 9, 11, 12, 13, 14, 15, 17, 22, 130, 2, 1. JSON: `item_totp` (`code`,
  `period`, `remaining_secs`).

### 3.11 `tyr folder list`

- Lists folders: ID and name. The agent decrypts the names (`folder-list`, `ipc-contract.md`
  section 6.16). The check order is the one of [section 3.8](#38-tyr-item-list), and it runs also
  when there are no folders. A long list is delivered as in 3.8.
- Order: by lower-cased name, then the name as stored, then ID. Folders are listed even when they
  hold no item. A folder whose name cannot be decrypted is left out with the warning of 3.8; when
  nothing could be decrypted the command is exit 1 `internal`.
- Human output: `<id>  <name>`, one line per folder, control characters printed as `?`. An empty
  result is `[]` under `--json` and nothing in human mode.
- Exit codes: 3, 4, 5, 11, 12, 14, 17, 22, 130, 2, 1. JSON: `folder_list`.

### 3.12 `tyr config list`

- Lists every known key with its effective value and its source (`default`, `file`, `env`, or
  `profile` from `v0.4.0`, [section 13](#13-the-configuration-file)). It reads the
  configuration file only: no agent, no network, no state directory, no account. The keys of the
  `agent` table are listed from #197; their values are the file's and the defaults, not what a
  running agent uses ([section 13.8](#138-the-agent-and-the-file)).
- Human output: one line per key, ordered by key, no header: `<key>  <value>  <source>`, two
  spaces; an array value is printed space-joined and an unset `pinentry.program` as an empty
  value. `--json`: `config_list`, an array ordered by key.
- Exit codes: 16, 1. JSON: `config_list`.

```console
$ tyr config list
agent.idle_timeout  15m  default
agent.notifications.debounce  2s  default
agent.notifications.enabled  true  default
agent.notifications.min_gap  30s  default
agent.notifications.retry.max  5m  default
agent.notifications.retry.min  5s  default
agent.sync.enabled  true  default
agent.sync.interval  1h  default
agent.sync.retry.max  1h  default
agent.sync.retry.min  1m  default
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
  `<VARIABLE> is set and overrides the configuration file`. When the key is one the agent reads
  (`agent.*`, `profile.<name>.agent.*`), one warning `restart tyr-agent for this to take effect`
  ([section 13.8](#138-the-agent-and-the-file)); `config unset` warns the same way. A duration
  out of its bounds is exit 2 like any value outside its set. `--json`: `config_set`, `{key, value}`,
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
  network (it is one of the things that work without an agent, section 3), and loads no
  configuration file ([section 13.4](#134-which-commands-load-it)). It reads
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

`v0.3.0` (#43, designed in #132); run by the agent from `v0.4.0` (D3 of #44, #196). Eight commands
change the vault on the server: `tyr folder create`, `tyr folder rename`, `tyr folder delete`,
`tyr item create`, `tyr item edit`, `tyr item delete`, `tyr item restore` and `tyr item repair`
(from `v0.6.0` also `tyr ssh generate` and `tyr ssh import`, [section 3.32](#332-tyr-ssh-v060)). The
CLI validates its command line, asks the secrets and generates a password when asked; the agent
selects, applies the refusals, encrypts, sends the request and updates the cache (`ipc-contract.md`
sections 6.17 to 6.22, `local-state.md` section 7). Each command is specified in its own section
(3.20 to 3.26, and 3.28); the input of `item create` and `item edit` is in 3.19. They are written
and tested on the pinned Vaultwarden only (`threat-model.md` section 9, "Server scope of writes").

- **Every write uses the network and none works offline** (section 9): there is no queued write.
  None asks for a confirmation (D8): `item delete` without `--permanent` moves to the trash, and
  `--permanent`, `folder delete` and the others do what they say. Under `--json` the document of
  section 7 is the only output; a human line names an ID and never a name or a secret.
- **Check order** (decided here, replacing the ten steps of `v0.3.0`). A failure stops the command
  at its step and later steps do not run:
  1. usage (2);
  2. the configuration (16, [section 13](#13-the-configuration-file));
  3. the agent (11, 12), before any input is read;
  4. the `--stdin-json` document, when given: it is read whole and validated (2);
  5. **the check**: one request with the selector and the non-secret fields, and no secret
     (`ipc-contract.md` section 6.17). The agent decides, in this order: the state (22); no
     session (`not_logged_in`, 3); no cache, a cache of version 1 or 2, and for `item create` a
     cache whose `user_id` is `null` (`not_synced`, 14); for a write that needs the key (the next
     point), a locked vault; the selector and the refusals (8, 9, 19); the fields the model
     refuses (2). It sends nothing to the server. So a command that is going to be refused asks
     no secret;
  6. on a locked vault: the unlock by a prompt (section 5) or exit 4 when none is possible, then
     the check again;
  7. the item secrets (10, 130, 17, 2), in the order of section 5;
  8. **the write**: one request with the fields, the secrets and the account stamp the check
     answered. The agent refuses a stamp that is not the account's current one: `not_logged_in`
     (3) with the message `tyr: the account changed while the prompt was open. Run: tyr auth
     login`, and nothing was sent;
  9. in the agent: the write waits its turn behind a sync or another write of the profile (18
     after 45 seconds, nothing sent); the selector and the refusals are resolved again against
     the cache as it is then (a stale first answer changes here at worst into 8, 9 or 19); the
     encryption; the request to the server; the cache update of `local-state.md` section 7, a
     follow-up sync included.
- **Key.** `item create`, `item edit`, `folder create` and `folder rename` always need an unlocked
  vault: they encrypt. `item delete`, `item restore` and `folder delete` encrypt nothing and need
  the key **only when a name is used**: when the argument has the shape of a UUID and an object
  with that ID is in the cache, and no narrowing flag needs a decryption (`--username`, `--uri`,
  or `--folder` by name), the command works with a locked vault. It still needs the agent, which
  holds the session and the cache (D13 of #44): the `v0.3.0` case "no agent running" is gone. The
  exit lists below say which codes this removes. A vault that locks between the check and the
  write (the idle timer fired) is exit 4 with no second prompt; a lock after the agent encrypted
  does not stop the write.
- **Interrupted.** A logout while the write waits or runs ends it: `not_logged_in` when nothing
  was sent, `outcome_unknown` (21) when the request was already on its way. A CLI that is killed,
  or loses the agent, after it sent the write: the agent completes the write and updates the
  cache, and the command, if it still runs, is exit 21 ([section 8](#8-errors)).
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
  and is not repeated. Exit 11, 12 and 18 are in each list, and 130 where a prompt can open.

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
   (section 5). From `v0.4.0` the lines are read after the check of 3.18, so a command that is
   refused leaves stdin unread.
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
  before it is sent to the agent; a password is never trimmed. A prompt answer or a stdin line
  (password, TOTP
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

- When the edit sets a password on an item that has a stored password, the agent decrypts the
  stored one, compares the two in constant time and zeroizes the old value at once
  (`ipc-contract.md` section 6.19). **Equal**: the new value is discarded; `login.password`,
  `passwordHistory` and `login.passwordRevisionDate` are untouched. **Different**, and also
  `--clear-password`: the old cipherstring goes, byte for byte, in front of `passwordHistory` as
  `{"password": <old>, "lastUsedDate": <now>}`, the list is cut to 5 (the oldest are dropped), and
  `login.passwordRevisionDate` is set to the same time (RFC 3339 UTC, the agent's clock; until
  `v0.3.0` the CLI's). No stored password and a new one: no history entry, and the revision date
  is set.
- Nothing of the old password reaches the CLI, and from `v0.4.0` no request compares a value the
  caller supplies with a ciphertext: the `same_as` field and the `encrypt-compare` capability of
  `v0.3.0` (#138) left the socket with #196 (`TM-SOCK-10`).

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

- **Request.** The agent makes a fresh item key (the item gets its own key, so the item is
  created in the format the server's own clients write) and encrypts under it the name, the
  username, the password, the TOTP secret, the notes and each URI. The body is that of
  `bitwarden-contracts.md` section 21.2 with `type` 1, `key` the wrapped item key,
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
  `null`; `uris` is `[]` when there is none, and each URI has its `uriChecksum` (21.18). The CLI
  wipes its
  buffers as soon as the request is sent and the agent its own as soon as it has encrypted
  (`TM-MEM-12`). The answer's cipher object (21.7) is added to the cache byte for byte.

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
  edit at all it is exit 2. Always needs an unlocked vault.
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
  server like any other rejection (section 8: `write_rejected`, 20). The agent syncs and the
  command fails;
  the retry is the user's (`bitwarden-contracts.md` section 21.8, D4).
- **Output.** `item_edit`: `{"id": "<uuid>", "changed": true}`. Human: `edited <id>`, or
  `unchanged <id>` when `changed` is false.
- **SSH key items** (`v0.6.0`). `item edit` changes the name, the folder and the notes of one
  (`--set-name`, `--set-folder`, `--clear-folder`, `--notes`, `--notes-stdin`, `--clear-notes`,
  and the same keys of `--stdin-json`) and keeps `sshKey` byte for byte
  (`bitwarden-contracts.md` section 24.4). A flag or key that only a login has is exit 19
  `not_a_login`. `item delete` and `item restore` take an SSH key item like a login; `item repair`
  does not. The other refusals of the write commands apply.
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
- **Key.** By ID with no narrowing flag that needs a decryption, no key: the command works on a
  locked vault (3.18). By name, with `--username`, with `--uri` or with `--folder` by name, the
  agent decrypts names as for `item get` and the vault is unlocked. Exit 4, 5, 17 and 130 occur
  only on those paths; 11 and 12 on every path.
- **Cache** (`local-state.md` section 7): the trash is an ordinary sync inside the write; a purge
  removes the entry. A purge repeated is `400` (`bitwarden-contracts.md` section 21.9), so an item
  already gone is `write_rejected` (20) after its sync.
- **Output.** `item_delete`: `{"id": "<uuid>", "permanent": false}`. Human: `trashed <id>`, or
  `deleted <id>` with `--permanent`.
- Exit codes: 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 17, 18, 19, 20, 21, 22, 130, 1. JSON:
  `item_delete`.

### 3.23 `tyr item restore <id>`

- Moves one item out of the trash. The argument is an **ID only**: anything that is not a UUID is
  exit 2, and no narrowing flag exists. It never needs a key or a prompt: it works with a locked
  vault, as `vault sync` does. It needs the agent (D13 of #44).
- An ID that is not in the cache is exit 8. **Refusals** (exit 19): an organization item, a
  non-login, and an item that is not in the trash (`item_not_trashed`). A blob cipher, readable or
  not, is restored like any login: no cipher body is sent.
- **Cache.** The server answers with the full cipher object (`bitwarden-contracts.md` section
  21.7) and the entry of that ID is replaced by its bytes.
- **Output.** `item_restore`: `{"id": "<uuid>"}`. Human: `restored <id>`.
- Exit codes: 2, 3, 6, 7, 8, 11, 12, 14, 18, 19, 20, 21, 22, 1. JSON: `item_restore`.

### 3.24 `tyr folder create <name>`

- Creates a folder. The agent encrypts the name under the user key and sends it. An empty name is
  exit 2. A name that a cached folder already has (equal after lower-casing; undecryptable names
  are not compared) is `folder_exists`, exit 19, nothing sent, decided at the check and again when
  the write runs. Always needs an unlocked vault.
- **Cache.** The folder object of the answer is added to the folder list.
- **Output.** `folder_create`: `{"id": "<uuid>"}`, `id` `null` only for an unreadable `2xx`. Human:
  `created <id>`.
- Exit codes: 2, 3, 4, 5, 6, 7, 11, 12, 14, 17, 18, 19, 20, 21, 22, 130, 1. JSON: `folder_create`.

### 3.25 `tyr folder rename <folder> <new-name>`

- Renames a folder. `<folder>` is selected as in 3.18; `<new-name>` is checked as in 3.24
  (`folder_exists` also when the name is the folder's own: nothing is compared away). Always needs
  an unlocked vault.
- **Cache.** The folder entry of that ID is replaced by the folder object of the answer.
- **Output.** `folder_rename`: `{"id": "<uuid>"}`. Human: `renamed <id>`.
- Exit codes: 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 17, 18, 19, 20, 21, 22, 130, 1. JSON:
  `folder_rename`.

### 3.26 `tyr folder delete <folder>`

- Deletes a folder, whatever it holds: the items stay, without a folder
  (`bitwarden-contracts.md` section 21.12). No count is printed, and no confirmation (D8).
  `<folder>` by ID with the folder in the cache needs no key (3.18); by name it does.
- **Cache.** An ordinary sync inside the write, which also shows the items without a folder.
  A folder already gone is `400` on the server, so it is `write_rejected` (20) after that sync.
- **Output.** `folder_delete`: `{"id": "<uuid>"}`. Human: `deleted <id>`.
- Exit codes: 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 17, 18, 20, 21, 22, 130, 1. JSON:
  `folder_delete`.

### 3.27 `tyr auth list`

Added by #66 (M10).

- Lists every profile the agent knows, ordered by name: its name, whether it is logged in, the
  server, the email, locked or unlocked, and whether its sync or its notification channel is
  failing (`profiles`, `ipc-contract.md` section 6.6). It needs
  the agent, no key and no network, and ignores `--profile` and `TYR_PROFILE`.
- A profile that logged out stays listed, as its server and email are kept. A profile whose state
  is unsafe or unreadable is listed with `error` set to `state_unsafe` or `state_unreadable` and
  the other fields `null`; the command still exits 0. A defect above the profiles (the state
  directory, its `lock` or `profiles`) is exit 22, since the list cannot be complete. Before the
  first login the list is empty: `[]` under `--json`, nothing in human mode.
- **Health (#243).** Of a logged-in profile; each field is `null` for one that is logged out or has
  an `error`:
  - `sync_failure`: `null`, or the time (`at`) and the `kind` (as in
    [section 3.7](#37-tyr-vault-status)) of the failure the sync is in now. A failed background run
    (the timer or a notification) or a failed first sync of a login sets it; any later successful
    sync (background, `tyr vault sync` or inside a write) clears it. A failed `tyr vault sync` or
    write sets nothing: that command showed its error. A rejected session sets it, whoever found
    out, with the kind `session_expired`.
  - `sync_stopped`: whether the server rejected the session, so that nothing is synced until the
    next `tyr auth login`.
  - `notifications`: the word `tyr vault status` prints.
  - A sync or a channel switched off in the configuration is not a failure. With
    `agent.sync.enabled = false`, a failed sync that a notification asked for, and a rejected
    session, still show.
  - The agent keeps this in memory only: after a restart nothing fails until a sync has run.
- **It can differ from `tyr vault status`**, whose `last failure` is the last failed background run
  and stays after a later success: a profile may show no failure here while
  `tyr vault status --profile <NAME>` still prints one.
- Human output: one line per profile, no header, two spaces between columns: `<profile>  <logged
  in or logged out>  <locked or unlocked>  <email>  <server>`. A profile with an `error` is
  `<profile>  error: <state_unsafe or state_unreadable>`.
- A line gains a note only when something is wrong, two spaces after the server: `sync failed
  (<kind>)`, `notifications down` (the channel is `unavailable`), or both in that order. A stopped
  profile has `sync stopped (session_expired)` alone.
- A profile name is PUBLIC; the email and the server are not, and are printed here because the
  command exists to print them.
- Exit codes: 11, 12, 22, 1. JSON: `auth_list`.

```console
$ tyr auth list
default  logged in  unlocked  user@example.test  https://vault.example.test
work  logged in  locked  work@example.test  https://vault.example.test  sync failed (server_unreachable)  notifications down
```

### 3.28 `tyr item repair [<item>]`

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
- Exit codes: 2, 3, 4, 5, 6, 7, 8, 9 (a `--folder` value), 10, 11, 12, 14, 17, 18, 20, 21, 22,
  130, 1. JSON: `item_repair`.

### 3.29 `tyr completion generate <shell>`

Synopsis: `tyr completion generate <bash|zsh|fish>` (`v0.5.0`, #61).

- Prints one completion script on stdout. It is made from the command definition of the binary
  that runs, so a new noun, verb or flag is in it without further work. It needs no agent, no
  account, no network and no configuration file, and reads nothing from the user's files.
- **The script is static** (R8 of #61). Completing never runs `tyr`, never contacts the agent and
  reads no file of `tyr`: nouns, verbs, flags and fixed values (such as `--field password` or a
  shell's name) complete, and so do the key names of `config get`, `config set` and `config
  unset`. Item, folder and profile names do not. Where nothing fixed is known the shell does what
  it does by default, which may be to offer file names.
- The key names are offered by the script only: the command line is parsed as before, and an
  unknown key is the usage error of 3.13 to 3.15.
- `--json`: `completion_generate`, `{"shell": "bash", "script": "<the script>"}`.
- Exit codes: 2, 1.

### 3.30 `tyr man generate <dir>`

Synopsis: `tyr man generate <DIR>` (`v0.5.0`, #61).

- Writes one man page of section 1 per command into `DIR`: `tyr.1`, `tyr-item.1`,
  `tyr-item-get.1` and so on. `help` has none. It needs no agent, no account, no network and no
  configuration file.
- `DIR` and its missing parents are created. A file with the name of a page is overwritten; no
  other file is touched.
- A page holds the command's help text and the version of `tyr`, and no date, path or user data.
- Prints nothing on success. `--json`: `man_generate`, `{"files": ["tyr-auth.1", ...]}`, the
  names written, sorted, without the directory.
- A directory or page that cannot be written is exit 1 with `tyr: cannot write the man pages.
  Check the directory and its permissions.` Pages already written stay.
- Exit codes: 2, 1.
- `tyr-agent(1)` is not generated: it is written by hand in `man/tyr-agent.1`. `tyr-agent-worker`
  has no page, since a person never runs it. How the archives carry the scripts and the pages is in
  [`docs/release.md`](../release.md).

### 3.31 `tyr agent`

Added in `v0.5.0` (#59). The noun controls the process, not an account: it takes no `--profile`,
reads no configuration file, needs no unlock and never prompts. `tyr vault status` stays about one
profile.

**Which way the agent is managed.** The *service manager* is `systemctl --user` on Linux, run from
the first of `/usr/bin/systemctl`, `/run/current-system/sw/bin/systemctl` and `/bin/systemctl`
that exists, and `launchctl` on macOS, run from `/bin/launchctl`. Never `PATH`. The manager is used
when it knows the shipped unit: `tyr-agent.service` (or `tyr-agent.socket`) is `loaded` under
`systemctl --user`, or, on macOS, the label `io.github.jaoppb.tyr-agent` is loaded or its plist is
in `~/Library/LaunchAgents/`. With no such program, no user manager to talk to or no unit, the
agent is handled directly. **`TYR_AGENT_SOCK`, set and not empty, bypasses the manager**: the
units listen on the default path, so no command of this noun asks the manager, and `start`, `stop`,
`restart` and `status` say so on stderr.

**`tyr agent start`** returns once the agent answers `hello` (within 10 seconds, else exit 11).
It prints `agent started` on stdout, or `agent already running`, and, when it started one, one
line on stderr saying how: `started tyr-agent through systemd`, `... through launchd`,
`started tyr-agent directly (no service unit installed)` or `started tyr-agent directly
(TYR_AGENT_SOCK is set)`. It never prompts and behaves the same in a script.

A **direct** start runs the `tyr-agent` in the directory of `tyr` itself, symbolic links resolved,
checked as the pinentry is (`TM-ACTOR-8`), and no other. It runs in a new session with the null
device on stdin and stdout, and its log goes to `agent.log` in the directory of the socket, mode
`0600`, truncated at each direct start. A failed start names that file. No argument and no added
environment variable is passed; the environment is inherited.

**`tyr agent stop`** returns once the socket no longer answers. With units, it asks the manager to
stop the socket and the service, both left enabled, so nothing starts the agent again until
`tyr agent start` or the next login; an agent started by hand that still answers then gets the
`stop` request too. Without units it sends `stop` (`ipc-contract.md` section 6.26). It prints
`agent stopped`, or `no agent is running` with exit 0. An agent without `stop` (an older one) is
exit 12 with the advice to stop it by hand.

**`tyr agent restart`** is `stop`, then `start`.

**`tyr agent status`** prints four lines: `agent: running` or `stopped`, `version: <build>` or
`none`, `service: installed` or `not installed`, `socket activation: listening` or `off`. Under
`--json`: `{"running", "version", "service_installed", "socket_listening"}`. It exits 0 when the
agent runs. When it is stopped it prints **the same document on stdout and exits 11**, with no
error document. It asks the manager first and does not connect to a listening activation socket
whose service is down, so it never starts the agent. With `TYR_AGENT_SOCK` set it asks no manager
and reports `not installed` and `off`. An agent of another protocol version is exit 12.

**`tyr agent install`** writes the units for the current user and enables socket activation and
start at login (no flag chooses one):

- Linux: `~/.config/systemd/user/tyr-agent.service` and `tyr-agent.socket`;
- macOS: `~/Library/LaunchAgents/io.github.jaoppb.tyr-agent.plist`.

The units name the `tyr-agent` beside `tyr`. When it resolves under `/nix/store`, the unit names
the first of `~/.nix-profile/bin/tyr-agent`, `/etc/profiles/per-user/<user>/bin/tyr-agent` and
`/run/current-system/sw/bin/tyr-agent` that resolves to the same file; with none, `install`
refuses (exit 1), since an upgrade or a garbage collection would break the store path.

`XDG_STATE_HOME` and `XDG_CONFIG_HOME`, when set and absolute, are written into the unit's
environment and named on stderr, so that the unit's agent uses the same directories; run
`install` again after changing one. On macOS the plist also sets `TYR_AGENT_SOCK` to the path of
its socket, the one `install` computes.

`install` then enables the units and starts them. A running agent that is not the unit's is
stopped with `stop` first, with a line on stderr (its keys are dropped); one that has no `stop`
makes `install` fail (exit 12).

**Edited units.** Each written file carries a line with a hash of the rest of it. A file whose
hash matches is overwritten by `install` and removed by `uninstall`; a file that was edited, or
that `tyr` did not write, is refused by name (exit 2) unless `--force` is given.

**`tyr agent uninstall`** stops the agent, disables the units and removes them. With none
installed it says so and exits 0.

`install` and `uninstall` refuse while `TYR_AGENT_SOCK` is set (exit 2), and fail when there is
no service manager (exit 1). Under `--json`: `start` and `restart` print `{"running": true,
"via": "systemd" | "launchd" | "direct" | "already"}`, `stop` `{"running": false}`, `install`
`{"installed": true}` and `uninstall` `{"installed": false}`.

- Exit codes: 2, 11, 12, 1. JSON: `agent_start`, `agent_stop`, `agent_status`, `agent_install`,
  `agent_uninstall`.

### 3.32 `tyr ssh` (`v0.6.0`)

Designed in #322; the contract of the keys and sockets is
[`ssh-agent-contract.md`](ssh-agent-contract.md). `list`, `public-key`, `generate` and `import`
need the agent and follow the check order of section 3, the unlock prompt included. No
command prints a private key; `item get` does (section 3.9).

```text
tyr ssh list [--folder <NAME or ID>] [--name <NAME>]
tyr ssh public-key <item> [--folder <NAME or ID>]
tyr ssh socket
tyr ssh generate <name> [--type ed25519|rsa] [--folder <NAME or ID>]
tyr ssh import <name> [<file>] [--folder <NAME or ID>] [--passphrase-stdin]
```

- **`list`** prints the keys of the profile that the agent can serve: `<id>  <fingerprint>
  <type>  <name>  <folder>`, two spaces between columns, type `ed25519` or `rsa`, ordered as the
  identity list. `--name` and `--folder` are those of `item list`. SSH key items of an
  unsupported type are left out, with one warning on stderr with their count. An empty result is
  exit 0.

- **`public-key`** prints `<ssh type> <base64> <item name>` and a newline, the line OpenSSH reads
  in a `.pub` file, control characters of the name as `?`. `<item>` is an ID or a name among SSH
  key items (section 6, no URL, no picker). No match is exit 8, several are exit 9. An
  unsupported key type is exit 19 `key_unsupported`.

- **`socket`** prints the SSH socket path of the selected profile
  (`ssh-agent-contract.md` section 8) and a newline. It needs no agent and does not look for one.
  It loads the configuration (exit 16); when `agent.ssh.enabled` is `false` it prints the path
  and one warning on stderr.

  ```sh
  export SSH_AUTH_SOCK="$(tyr ssh socket)"
  ```

- **`generate`** has the agent make the key: `--type ed25519` (default) or `rsa` (4096 bits).

- **`import`** reads an OpenSSH or PKCS#8 private key, encrypted or not, from `<file>`, or from
  stdin when `<file>` is absent or `-`. The CLI reads at most 64 KiB and does not parse it
  (`TM-SSH-7`). A file that is not a regular file is exit 2; one that group or others can read,
  checked on the opened file, is exit 19 `key_file_unsafe`; a larger one is exit 2. The file is
  not changed or removed. A key that does not parse or whose type is not supported is exit 19
  `key_unsupported`.
  - **Passphrase.** The agent says when the key needs one. The CLI then asks pinentry or the
    terminal, up to 3 attempts, or reads line 1 of stdin under `--passphrase-stdin`, which needs a
    `<file>` (else exit 2). A wrong passphrase is exit 5 `wrong_passphrase`; no prompt possible is
    exit 10. It is never taken from argv or the environment.

- **`generate` and `import` are writes** (section 3.18): they need the network and an unlocked
  vault, follow its check order, and create a personal item (`bitwarden-contracts.md` section
  24.4). Names are not unique; a second item of the same name or key is not refused. Output is the
  ID alone (`TM-LEAK-6`): human `created <id>`, JSON `ssh_generate` or `ssh_import`
  (`{"id": "<uuid>"}`, `null` only for an unreadable `2xx`). `tyr ssh public-key <id>` then prints
  the public key.

- Delete, restore, rename, notes and folder moves are the `item` commands (3.21 to 3.23).

- Exit codes: `list` and `public-key` 2, 3, 4, 5, 8, 9, 11, 12, 14, 16, 17, 19, 22, 130, 1;
  `socket` 2, 16, 1; `generate` and `import` also 6, 7, 10, 18, 20, 21. JSON: `ssh_list`,
  `ssh_public_key`, `ssh_socket`, `ssh_generate`, `ssh_import`.

## 4. Starting the agent

The user starts the agent by running `tyr-agent`. It stays in the foreground, logs to stderr
(level from `TYR_LOG`, default `info`), and exits on `SIGTERM` (`TM-MEM-5`: exit zeroizes like
lock, and waits for no network or disk operation, `TM-MEM-14`). The CLI never spawns it
(`ipc-contract.md` section 8.1) except for `tyr agent start` and `restart`, which a person typed
for that ([section 3.31](#331-tyr-agent)). Every profile starts
locked; one that is logged in starts its background sync at once
([section 9](#9-network-and-cache-behaviour)).

**Flags.** `tyr-agent` takes `--help` and `--version` and nothing else. The flag `--idle-timeout
<DURATION>` of `v0.1.0` to `v0.3.0` is **removed** (P5 of #192): the idle timeout is the key
`agent.idle_timeout` of the configuration file ([section 13.2](#132-keys)). An agent started with
the old flag prints the usage error of an unknown argument and exits 2, so a unit file that
passes it must be edited.

**Environment.** `TYR_AGENT_SOCK` and `XDG_RUNTIME_DIR` (the socket, `ipc-contract.md` section 3),
`XDG_STATE_HOME` and `HOME` (the state directory), `XDG_CONFIG_HOME` and `HOME` (the configuration
file), and `TYR_LOG`. It reads no `TYR_PROFILE`: a request names its profile. A service unit gives
the agent its own environment: when `XDG_CONFIG_HOME` or `HOME` differ from the person's shell the
agent reads another configuration file than `tyr config path` prints.

**What it does at start**, in this order, and what stops it. `tyr-agent` is a supervisor that
starts one `tyr-agent-worker` per profile (`ipc-contract.md` section 11); a person runs
`tyr-agent` only, and `tyr-agent-worker` is installed beside it and never run by hand. Each failure
that stops the start is one line on stderr, `tyr-agent: <message>`, with no path and no value from
a file (`TM-LEAK-2`), and nothing is served:

| Step | Failure | Message or what happens | Exit |
| :-- | :-- | :-- | --: |
| Harden the process (`TM-MEM-6`, `TM-MEM-7`) | core dumps cannot be disabled, or debugger attach cannot be denied | `cannot disable core dumps` or `cannot deny debugger attach` | 1 |
| Read `config.toml`, once, for every profile (`TM-DISK-10`, [section 13.8](#138-the-agent-and-the-file)) | the file or its directory is unsafe | `the configuration file or its directory has unsafe ownership or permissions. Fix them. Its path: tyr config path` | 16 |
| | the file is unreadable, over 64 KiB, not UTF-8 or not TOML, or a key the agent uses has the wrong type or is out of bounds | `the configuration file is not valid. Fix it. Its path: tyr config path` | 16 |
| Check the worker program (`ipc-contract.md` section 11.4) | `tyr-agent-worker` is not beside `tyr-agent`, or cannot be run | `cannot run tyr-agent-worker. Install it in the same directory as tyr-agent.` | 1 |
| | the file or its directory is unsafe | `tyr-agent-worker or its directory has unsafe ownership or permissions. Fix them.` | 1 |
| Take the state directory (`local-state.md` section 6, S2 of #193) | its lock is held by another `tyr-agent`, or by a `tyr` of `v0.3.0` that is running a command | `another tyr-agent, or an older tyr command, is using the state directory. Stop it, then start tyr-agent again.` | 1 |
| Move the files of `default` to `profiles/default/` when they are in the old place (`local-state.md` section 8.1) | a file cannot be moved | the agent starts; `default` answers the state error and the move is retried | |
| | files in both places | nothing moves; one `warn` line at every start | |
| Bind the public socket (`TM-SOCK-1`, `TM-SOCK-5`) and one private socket per profile | the socket directory is unsafe, or a live agent answers on the socket | as in `v0.3.0` | 1 |
| | the public socket path is so close to the system limit that a private one, 4 bytes longer, passes it | `the socket path is too long for the private sockets beside it; use a shorter one` | 1 |
| Start one worker per profile | the worker program changed and fails the check | that profile answers `internal`; one `warn` line | |
| | a worker is of another build | that profile answers exit 12 until the agent is restarted | |

- Exit 16 is the number the CLI uses for the same fault (P14 of #192); no new exit number exists.
  There is no fallback to the defaults. An absent file is not an error. An unknown key of a table
  the agent reads is one warning in its log, with the key name, and is ignored.
- An unsafe or unreadable **state** does not stop the agent (S4 of #193): it starts, answers every
  command that needs the state with exit 22, syncs nothing for that profile, and looks at the
  state again at each such request, so a repaired directory needs no restart.
- `tyr` hardens itself too and fails with the `internal` error of [section 8](#8-errors) when it
  cannot (`TM-MEM-11`).
- A changed configuration value takes effect at the next start: there is no reload (D7 of #44).

**Account events in the log.** At the default level the agent writes one line for each of these,
each with `profile=<name>` and no other value of the request or the account (`TM-LEAK-1`,
`TM-LEAK-2`):

| Level | Line |
| :-- | :-- |
| `info` | `signed in`, `signed out`, `unlocked`, `locked`, `idle timeout: locked` |
| `warn` | `sign-in failed`, `sign-out failed`, `unlock failed`, `sync failed`, `background sync failed`, each with `code=<error code>` |
| `warn` | `write failed`, with `request=<type of the request>` and `code=<error code>` |

- A failure is a line at every attempt, with no deduplication: the backoff of the sync and the key
  derivation bound the rate. A refused pre-check of a sign-in or a write is a failure too.
- `locked` is written only for a profile whose key was dropped, one line for each with `--all`.
  `sign-out --all` writes one line for each profile that had a session or could not be signed out.
  A defect above the profiles is no profile's, so its `sign-out failed` names none.
- A failed sync is one line for the run, however many requests wait for it.
- Successful syncs and writes, a pre-check that passes and a sign-in that asks for a second factor
  write nothing. A refused read, and a `lock` of a name the agent does not hold, are at `debug`.

The log also has `worker started` and `worker exited` lines (the second a `warn`, with the exit
status or the signal), each with `profile=<name>`, and every line of a worker carries
`profile=<name>`. A worker that dies is started again at once, locked. A worker inherits the
supervisor's environment, so the variables above reach it; the `LISTEN_*` variables of socket
activation are removed.

**Restart after an upgrade.** The CLI and the agent of `v0.4.0` speak protocol `2` and those of
`v0.3.0` protocol `1` (`ipc-contract.md` section 5). An agent left running across an upgrade
answers every command with exit 12 until it is stopped and started again; so does a new agent to
an old `tyr`. Upgrade both binaries, then restart the agent:

```text
tyr: the agent speaks another protocol version. Stop it, then run: tyr agent start
```

`auth login` needs the agent, so first use takes two steps: `tyr agent start`, then
`tyr auth login`. Exit 11 and its message are the guide:

```text
tyr: the agent is not running. Start it with: tyr agent start
```

**Waiting for the agent.** A script that starts `tyr-agent` and goes on at once must wait until a
command no longer exits 11, not until the socket file exists: a killed agent leaves its file
behind. Give up after a while, since an agent that could not start never answers:

```sh
tyr-agent &
for _ in $(seq 100); do
  tyr vault status > /dev/null 2>&1
  [ $? -ne 11 ] && break
  sleep 0.1
done
```

**Service units** (`v0.5.0`). The units are shipped: `units/systemd/tyr-agent.service`,
`units/systemd/tyr-agent.socket` and `units/launchd/io.github.jaoppb.tyr-agent.plist`, in the
repository and in every release archive (`share/tyr/units/`). They are
templates: replace `@TYR_AGENT@` with the absolute path of `tyr-agent` and, in the plist,
`@SOCKET@` with the socket path of the user (`ipc-contract.md` section 3). `tyr agent install`
fills the same templates.

**Socket activation.** systemd or launchd creates and owns the socket, and the first connection
starts the agent, which takes it (`ipc-contract.md` section 8.1). Login also starts it
(`WantedBy=default.target`, `RunAtLoad`), so that the background sync runs before the first
command. With the socket unit alone, the sync starts with that command. `Restart=on-failure`
(`KeepAlive` on a failed exit) does not restart after `tyr agent stop`, which exits 0;
`RestartPreventExitStatus=2 16` does not restart an agent that refused its arguments or its
configuration.

A unit's environment is not the shell's: `tyr agent install` records `XDG_STATE_HOME` and
`XDG_CONFIG_HOME`; a hand-made unit must set what it needs.

## 5. Prompting and non-interactive use

- By default `tyr` prompts on the controlling terminal with echo off. Prompt text goes to the
  terminal, never to stdout, so `tyr item get x --field password | cmd` can still prompt. This
  follows the prompting guidance of the Command Line Interface Guidelines (<https://clig.dev>).
- **Who asks.** For a command, only the CLI prompts. From `v0.6.0` a worker starts pinentry for
  a request on an SSH socket, which no command takes part in
  ([`ssh-agent-contract.md`](ssh-agent-contract.md) section 10). For a command, the agent asks
  nobody (`TM-LEAK-5`): the CLI asks first and the value travels in the request, base64 and zeroized
  on both ends (`ipc-contract.md` section 6.2). A dialogue that takes several requests (a login with
  a second factor, an unlock retry, a write) keeps nothing in the agent between them
  (`ipc-contract.md` section 6.23).
- **Pinentry is opt-in.** When `pinentry.program` is set ([section 13.2](#132-keys)) the master
  password and the TOTP code are asked through that program, always, with or without a terminal,
  and there is no fallback to the terminal. From `v0.6.0` `pinentry.program` may name one
  program for a terminal and one for a display (section 13.2). The email is not a secret and is
  never asked through pinentry: it is asked on the terminal, or comes from `--email`. The protocol,
  the check of the program and the child process are in
  [`pinentry-protocol.md`](pinentry-protocol.md).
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
  `--stdin-json` document), as 3.19 says. The order is the check of 3.18 and the unlock of a
  locked vault first, then the password, the TOTP secret and the notes, asked once each, never
  twice. The source is chosen once for the command, as below, but on a write the
  stdin flags are for item secrets only: the unlock **never reads stdin**, so a locked vault is
  unlocked by pinentry or the terminal, or is exit 4 under `--no-prompt` or with no prompt
  possible. A prompt flag (`--password`, `--totp`, `--notes`) with `--no-prompt`, or with neither a
  terminal nor a pinentry, is exit 10 (`prompt_required`) before any prompt or request. End of
  input before a wanted stdin line is exit 10, Ctrl-C or a cancel at any prompt is exit 130 with
  nothing sent and the cache untouched, and an over-long line is exit 2. The item-secret dialogues
  are those of `pinentry-protocol.md` section 5.3, unchanged in `v0.4.0`; the CLI asks them through
  `tyr-prompt` and sends the values in the write request (`crate-layout.md` section 4). The
  `--stdin-json` document is read whole, once, before the check and any prompt.
- The source of the secrets is chosen once per command: `--password-stdin`, then `--no-prompt`
  (nothing is asked), then the configured pinentry, then the terminal.
- A prompt is possible when `--no-prompt` is absent and either a pinentry is configured or a
  controlling terminal can be opened.
- A read command (`item list`, `item get`, `item totp`, `folder list`) on a locked vault prompts for
  the master password, unlocks, and continues when a prompt is possible. Otherwise it fails with
  exit 4. The prompt comes after the agent answered `locked`, so after its state, session and cache
  checks, and fails like `vault unlock`: a wrong password is exit 5, Ctrl-C is 130 and an over-long
  line is 2. The unlock carries the account stamp of that answer (section 3.4) and never waits
  behind a sync or a write. Read commands have no `--password-stdin`. `folder list` is covered
  here too (decided
  here), because it decrypts folder names.
- A command that needs input it cannot get (`auth login` or `vault unlock` without a terminal and
  without `--password-stdin`, or `--email` on a first login) fails with exit 10.
- Wrong password or wrong code: one attempt, no retry loop, on `auth login` and under
  `--password-stdin`. The code is asked only after the server required a second factor; the CLI
  keeps the master password in its zeroizing buffer meanwhile and sends both again (section 3.1).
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
  13.2](#132-keys)), base domain unless changed, sent by the CLI in the request. The agent decrypts
  the URIs and compares them; `tyr` only learns which items matched, so no URI reaches its memory
  for the selection (`item get` then prints the URIs of the one chosen item). Equivalent domains
  are not applied (#104).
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
  decrypted and were not checked`, also whatever the outcome. From `v0.4.0` the whole selection
  runs in the agent (`ipc-contract.md` section 6.13) and no capability is read. When the cache
  held something to decrypt and nothing was usable the command is exit 1 `internal`
  (`undecryptable`), with no warning. An ID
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
- **Where it runs** (`v0.4.0`, P11 of #192). Matching, fuzzy matching and the order are the
  agent's. Only when the picker can open does the CLI ask for candidates, sending `cli.fuzzy_match`
  with the request; the agent then answers the rows of the menu (the ID, the name, the username
  and the folder of each) in place of exit 9 or 8, and the chosen ID goes in a second request. The
  agent keeps nothing in between. With the picker off or unable to open, no candidate row ever
  crosses the socket.
- `item totp` offers the same items as `item get`; choosing one with no TOTP secret is exit 13.
- The warnings for skipped entries and unchecked URIs are written before the menu. Nothing is held
  in the agent and nothing is sent to the server while it is open. If the agent locks meanwhile, the
  next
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
  | `vault status` | `vault_status`: `state`, `idle_timeout_secs`, `last_sync`, `background_sync` (`state`, `last_success`, `last_failure` with `at` and `kind`), `notifications`, and `profile`. Until `v0.3.0` it also had `agent`, removed in `v0.4.0` (below) |
  | `auth list` (#66) | `auth_list`: array of `profile`, `logged_in`, `server`, `email`, `state`, `sync_failure`, `sync_stopped`, `notifications`, and `error` for a profile whose state cannot be read |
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
  | `ssh list` (`v0.6.0`) | `ssh_list`: array of `id`, `name`, `folder`, `type`, `public_key`, `fingerprint` |
  | `ssh public-key` (`v0.6.0`) | `ssh_public_key`: `id`, `public_key`, `fingerprint` |
  | `ssh socket` (`v0.6.0`) | `ssh_socket`: `path`, `enabled` |
  | `ssh generate`, `ssh import` (`v0.6.0`) | `ssh_generate`, `ssh_import`: `id` |
  | `config list` | `config_list`: array of `key`, `value`, `source` (`default`, `file`, `env`; `profile` from #66) |
  | `config get` | `config_get`: `key`, `value`, `source` |
  | `config set` | `config_set`: `key`, `value` (a string or an array of strings, as the key) |
  | `config unset` | `config_unset`: `key` |
  | `config path` | `config_path`: `path`, `exists` |
  | `password generate` | `password_generate`: `password` (the value, for both modes; SECRET) |
  | `completion generate` | `completion_generate`: `shell`, `script` |
  | `man generate` | `man_generate`: `files` |
  | any error | `error`: `error` with `code`, `message`, `exit_code` (1 to 21, or 130 for `cancelled`), and `candidates` |

- Folders are shown by name in item documents, and `null` when the item has none. Timestamps are
  RFC 3339 in UTC.

- Under `--json`, an error is one JSON object on stderr with a stable `code` string, a human
  `message`, and the exit code. stdout stays empty on error.
  The JSON `message` has no `tyr:` prefix (only the human stderr line has it), and under `--json`
  every stderr line is a JSON object, with the error document as the last line. An error whose
  message names a profile also has `profile` ([section 14](#14-profiles)).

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

- **The one breaking change of `v0.4.0`** (P7 of #192): `vault_status` loses `agent`. With D13 the
  command is exit 11 without an agent and exit 12 with one of another version, so the field could
  only say `reachable`. A script that read `.agent` reads the exit code instead. The fields
  `background_sync` and `notifications` are new; `state` and `idle_timeout_secs` are never `null`
  any more. A duration of the `agent` table is a string in `config_get`, `config_list` and
  `config_set` (`"15m"`).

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

- **Documents designed ahead of the code** (`v0.4.0`, #192). While the code lagged, the new shape
  of an example pinned by a test was a second file, `v0.4.0-<name>.json`; #194 moved each over the
  old one and removed the old branch of the schema. No error `code` was added or removed in
  `v0.4.0`.

- `v0.6.0` adds the codes `wrong_passphrase`, `key_unsupported` and `key_file_unsafe` to the
  schema (#322). Their `error-exit-*` examples come with the story that raises them, since a
  contract test matches every such example to an error the CLI can raise.

## 8. Errors

The exit codes are fixed. `sysexits(3)` is not used: it has no slot for locked, not logged in, or
ambiguous, and its codes (64 and up) cannot carry the distinctions scripts need here.

| Exit | Class | `code` strings | When |
| --: | :-- | :-- | :-- |
| 0 | Success | | |
| 1 | Internal or unexpected | `internal`, `unsupported`, `client_version_refused` | `auth login` on a server that requires a newer client; unexpected failure; includes agent errors `internal`, `invalid_request`, `too_large`, an unknown KDF |
| 2 | Usage error | `usage`, `already_logged_in` | Bad flags or arguments |
| 3 | Not logged in | `not_logged_in` | Any command that needs an account |
| 4 | Vault locked | `vault_locked` | A read or a write needs the key and no prompt is possible; the vault locked again between the unlock and the request |
| 5 | Authentication failed | `wrong_password`, `wrong_totp_code`, `unsupported_two_factor`, `wrong_passphrase` | Login or unlock; the passphrase of an imported key (`v0.6.0`) |
| 6 | Session expired | `session_expired` | Refresh token rejected; log in again |
| 7 | Server unreachable, rate limited or sync failed | `server_unreachable`, `rate_limited`, `sync_failed` | `auth login`, `vault sync`, and every write command before its request was sent or when the server limits it (the table of the server's answers below) |
| 8 | No item matches | `no_match` | `item get`, `item totp`, `item edit`, `item delete`, `item restore`, `item repair`, a folder selector (3.18) |
| 9 | Ambiguous match | `ambiguous_match` | `item get`, `item totp`, `item edit`, `item delete`, a folder selector (3.18); `candidates` are item IDs, or folder IDs for a folder |
| 10 | Input required but no prompt possible | `prompt_required` | Non-TTY without `--password-stdin`, or `--no-prompt`; on a write, an item-secret prompt flag (`--password`, `--totp`, `--notes`) with `--no-prompt` or with no prompt possible, or end of input before a wanted stdin line (3.19) |
| 11 | Agent not answering | `agent_unavailable` | Every command that touches an account, when no agent answers (D13 of #44; section 3). The message prints `tyr agent start` as the command to run. Also `tyr agent status` of a stopped agent (with its document, no error), and `start` with no answer in time. Also an agent that stopped answering during a command, except a write already sent (21) |
| 12 | Agent protocol version mismatch | `agent_version_mismatch` | The agent speaks another protocol version than `2`, typically one left running across an upgrade; also an agent that answers a request of protocol 2 with `unsupported`. The message says to restart the agent. From `v0.5.0` also an agent that answers `agent_version_mismatch` itself, since it was upgraded while it was running (`ipc-contract.md` section 11.3), with a message of its own. The capability cases of `v0.3.0` (`uri-match`, `encrypt`, `encrypt-compare`) are gone: protocol 2 has no capability |
| 13 | Field absent on the item | `field_absent` | `item totp` with no TOTP, `--field` on an absent field |
| 14 | Vault not synced | `not_synced` | `item list`, `folder list`, `item get`, `item totp` when logged in and `vault.json` is absent, or is of version 1 (`v0.1.0`) or 2 (`v0.2.0`; the cache of `v0.3.0` is version 3): sync again |
| 15 | TOTP secret not supported | `totp_unsupported` | `item totp` on a secret in a format `tyr` does not support; `item create` and `item edit` with a TOTP secret the agent refuses |
| 16 | Configuration unusable | `config_unsafe`, `config_invalid` | Any command that loads the configuration file ([section 13](#13-the-configuration-file)); `config set` and `config unset` on a file `tyr` must not rewrite. `tyr-agent` exits with the same number when it refuses the file at start ([section 4](#4-starting-the-agent)) |
| 17 | Pinentry unusable | `pinentry_unsafe`, `pinentry_failed` | A command that has to ask through the configured pinentry: `auth login`, `vault unlock`, `item list`, `item get`, `item totp`, `folder list`, and the write commands that unlock or ask an item secret ([`pinentry-protocol.md`](pinentry-protocol.md)) |
| 18 | State busy | `state_busy` | `vault sync` and the write commands, when the agent kept the request waiting 45 seconds behind another sync or write of the same profile. It changed nothing and is safe to run again unchanged (`local-state.md` section 6, `ipc-contract.md` section 8.3). From `v0.4.0` no other command answers it: a login, a logout, an unlock, a lock and the reads never wait |
| 19 | Write refused | `organization_item`, `not_a_login`, `unreadable_format`, `read_only_format`, `item_trashed`, `item_not_trashed`, `unsupported_encryption`, `folder_exists`, `key_unsupported`, `key_file_unsafe` | A write that `tyr` refuses before any request (below); `key_unsupported` also from `ssh public-key`. Reason for a number of its own: repeating never helps, and it is neither a usage error, a server fault nor an internal one, so a script must tell it from 20 and 21 |
| 20 | Write rejected | `write_rejected` | The server answered a write with a JSON `400` or `422`: not applied; the command synced and failed. Reason: the one failure where "run it again" is right after a sync, unlike 19 and 21 |
| 21 | Outcome unknown | `outcome_unknown` | A write whose request was sent and got no usable answer, or a `3xx`, a `5xx` or an answer over 1 MiB: the change may have been applied. From `v0.4.0` also a write that a logout interrupted after it was sent, and a write command that lost the agent after it sent its request. Reason: the only failure that must not be repeated blindly, a create would duplicate |
| 22 | State unusable | `state_unsafe`, `state_unreadable` | Any command that needs the state, when the agent finds that the state directory or a file in it fails the ownership and mode rules (`state_unsafe`) or cannot be read (`state_unreadable`, `local-state.md` section 5). Reason for a number of its own (#43 D13): the user has to act on the state directory; it is neither a `tyr` bug, as `internal` suggests, nor something to run again |
| 130 | Cancelled | `cancelled` | Ctrl-C at a prompt (the shell's convention for SIGINT, 128 + 2) |

The schema binds each `code` to its exit code.

**What changes, appears or goes in `v0.4.0`** (#192). No exit number and no `code` is added or
removed (P14): every case the agent move creates fits an existing class.

| Exit | Change |
| --: | :-- |
| 1 | `internal` now also covers a protocol fault between the CLI and the agent (`invalid_request`, `too_large`). The agent's own `unsupported` splits: a stored KDF it does not support stays `unsupported`, a request it does not know is 12 |
| 3, 14, 22 | Decided by the agent, so only after it answered: with no agent the command is 11 |
| 4 | Also from a write |
| 11 | Every command that touches an account (D13), `vault status`, `vault sync`, `auth status`, `auth logout` and the writes by ID included |
| 12 | The capability cases are gone; `vault status` answers it instead of printing `incompatible` |
| 16 | Also the exit code of `tyr-agent` itself on a refused configuration file |
| 18 | Narrowed to `vault sync` and the writes; a new message |
| 21 | Two new cases: interrupted by a logout, and a lost agent |
| 2 | A ninth profile (#66) is `usage` |

Mapping of the agent's answers (`ipc-contract.md` section 7) to this table. **The classification
is by the `code` and the `detail` of the answer, and for the server by status and structure
(`bitwarden-contracts.md` sections 8.1, 9.1 and 21.8): never by a message text.** The CLI prints
its own wording; the agent's message is never shown.

| Agent `code` | Exit | CLI `code` |
| :-- | --: | :-- |
| a `code` of the table above (`not_logged_in`, `not_synced`, `wrong_password`, `session_expired`, `state_busy`, `write_rejected`, the refusals of exit 19 and the others) | its own | the same `code`; a `detail` only picks the message |
| `locked` | 4 | the prompt path of section 5 first; `vault_locked` when no prompt is possible, when the unlock attempts are used up as exit 5, or when the request sent after an unlock is `locked` again (no second prompt) |
| `usage` | 2 | `usage`, the message of its `detail` |
| `unsupported` (a stored KDF or key type) | 1 | `unsupported` |
| `unsupported` (the request itself) | 12 | `agent_version_mismatch` |
| `agent_version_mismatch` (from `v0.5.0`: a worker of another build) | 12 | `agent_version_mismatch`, with the message of an upgraded agent |
| `invalid_request`, `too_large` | 1 | `internal` |
| `internal` | 1 | `internal`; with the detail `undecryptable` or `item_undecryptable`, the message of that case |
| a closed connection or no answer in time | 11 | `agent_unavailable`; 21 `outcome_unknown` for a write request already sent |

Agent connection outcomes: no answer (connection refused, no such file, a dead socket file, or a
failed safety check) is exit 11; a `hello` with a different protocol version is exit 12.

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
| Agent upgraded while it ran (from `v0.5.0`) | 12 | `tyr: the agent was upgraded while it was running. Run: tyr agent restart` |
| Cancelled | 130 | `tyr: cancelled.` |
| Input line too long | 2 | `tyr: the input line is too long.` |
| First sync failed, at login | 7 | `tyr: logged in, but the first sync failed. Run: tyr vault sync` |
| Sync failed | 7 | `tyr: the sync failed; the previous cache is kept. Run: tyr vault sync` |
| Vault not synced | 14 | `tyr: the vault has not been synced. Run: tyr vault sync` |
| State busy | 18 | `tyr: the agent is busy with another sync or change of this vault. Run the command again.` (until `v0.3.0`: `another tyr command is changing the state`) |
| Waiting, not an error | | `waiting for the server...` on stderr after 5 seconds, on a terminal only (section 3) |
| Wrong passphrase of a key (`v0.6.0`) | 5 | `tyr: wrong passphrase of the key. Run the command again.` |
| Too many profiles (#66) | 2 | `tyr: this agent already holds 8 profiles. Log in under an existing one.` |
| Write interrupted by a logout, after it was sent | 21 | `tyr: the account was logged out while the change was being sent; it may have been applied. Log in, then check before running the command again.` |
| Agent lost during a write | 21 | `tyr: no answer from the agent; the change may have been applied. Start tyr-agent, run: tyr vault sync, and check before running the command again.` |
| Account changed during a prompt | 3 | `tyr: the account changed while the prompt was open. Run: tyr auth login` |
| TOTP secret not supported | 15 | `tyr: the item's TOTP secret is in a format tyr does not support.` |
| TOTP secret not supported, on a write | 15 | `tyr: the TOTP secret is in a format tyr does not support.` |
| Empty result | 0 | none: `item list` prints nothing (`[]` under `--json`) |
| No match | 8 | `tyr: no item matches. Run: tyr item list` |
| Ambiguous result | 9 | see [section 6](#6-item-selection-and-ambiguity) |
| Non-TTY, no stdin flag | 10 | `tyr: a prompt is needed but not possible. Use --password-stdin or run from a terminal.` |
| Agent absent | 11 | `tyr: the agent is not running. Start it with: tyr agent start` |
| Version mismatch | 12 | `tyr: the agent speaks another protocol version. Stop it, then run: tyr agent start` |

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

The eight refusals of exit 19 (`v0.3.0`, #132; `read_only_format` of #152). Each is decided by the
agent from the cache alone, at the check before any prompt, with nothing sent to the server, and
again when the write runs (section 3.18). Each message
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
| `key_unsupported` (`v0.6.0`) | `ssh import` of data that is not a private key of a supported type; `ssh public-key` of such an item | `tyr: the key is not a private key of a supported type (Ed25519, or RSA of 2048 to 4096 bits).` |
| `key_file_unsafe` (`v0.6.0`) | `ssh import` of a file that group or others can read | `tyr: the key file can be read by others. Run: chmod 600 on it.` |

From `v0.6.0` the message of `not_a_login` reads `tyr: the item is not a login or SSH key, or the
change needs a login. Use another client.`

**The server's answers to a write** (`v0.3.0`, #132). The classification is by status and
structure, never by message text (`bitwarden-contracts.md` section 8.1); each row of its section 21.8
is here. A write is repeated automatically in one case only, the `401` (D4); every other failure
is the user's to repeat. The cache effect of each success is in `local-state.md` section 7.

| Answer (`bitwarden-contracts.md` 21.8) | Result |
| :-- | :-- |
| `200` with the expected body | success; the cache update of `local-state.md` section 7 |
| `200` or any `2xx` whose body is not what the write expects | **success**: the write was applied (21.9). The follow-up sync runs; a create's `id` is `null`; the warning below only when that sync fails |
| `401`, HTML | refresh the token once and repeat the write once (no write was applied, 21.8), then `session_expired`, exit 6 |
| `400` or `422` with a JSON error body, on any write | `write_rejected`, exit 20: **not applied**. The agent runs one ordinary sync in the same turn of its queue, then the command fails with `tyr: the server rejected the change; the vault was synced. Check the item, then run the command again.`; when that sync fails the message is `tyr: the server rejected the change. Run: tyr vault sync, then run the command again.` Nothing is retried. This is the D13 fallback: a stale revision, an item or a folder that is gone, a dangling folder and the others are not told apart, and no message text is read. The "sync, and retry once" of 21.8 is the user's retry |
| `422` or `400`, HTML (the server could not read the body) | `internal`, exit 1, not applied: a `tyr` bug |
| `429` | exit 7 `rate_limited`, nothing applied: `tyr: the server is limiting requests; nothing was changed. Wait a minute, then run the command again.` |
| DNS or connection failure before the request left | exit 7 `server_unreachable`, nothing applied: `tyr: cannot reach the server; nothing was changed. Check the network, then run the command again.` |
| TLS or certificate failure | exit 7 `server_unreachable`, nothing applied: the certificate message above |
| a timeout or a dropped connection after the request was sent; a `3xx`; a `5xx`; a body over 1 MiB | `outcome_unknown`, exit 21: `tyr: no answer from the server; the change may have been applied. Run: tyr vault sync, and check before running the command again.` **No sync is attempted**: the outcome is the person's to check, and a sync would keep the queue of the profile busy past the 45-second bound of those waiting |

A write the server accepted whose cache update or follow-up sync then failed is **exit 0**, the
document of section 7, and one warning on stderr: `the change was saved, but the local cache could
not be updated. Run: tyr vault sync`.

The two messages of the local state (`local-state.md`) are exit 22. From `v0.4.0` the agent finds
the fault and every command that needs the state reports it; the agent itself keeps running and
looks again at the next request (S4 and S5 of #193), so a repaired directory needs no restart:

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

Rewritten for `v0.4.0` (#44, #192).

### 9.1 Who uses the network

- **Only the agent.** The CLI makes no request to the server and opens no state file
  (`TM-DISK-9`). `tyr password generate` and the `config` noun use neither the agent nor the
  network.
- The agent uses the network **for a command**: `auth login`, `vault sync` and the write commands
  (`item create`, `item edit`, `item delete`, `item restore`, `item repair`, `folder create`,
  `folder rename`, `folder delete`). A write needs it and never works offline; there is no queued write.
- The agent uses the network **on its own**, for every profile that is logged in: the background
  sync and the notification channel (9.3, 9.4). It does so from its start, while the vault is
  locked and across the idle timeout (D5 of #44): **locked means no key, not no traffic.** What
  stops it is 9.5.
- Offline (exit 7) never prevents reading, locking, or unlocking.

### 9.2 The cache and the reads

- The read commands (`item list`, `item get`, `item totp`, `folder list`) read the agent's cache,
  **never sync on their own**, and work offline. **There is still no staleness check**: whatever
  the cache holds is listed, with no hint, however old it is (D8 of #44). `tyr vault status` is
  where the age of the cache and a failing background sync show. No cache is exit 14.
- A write never reads the cache stale on purpose either: it resolves its selector against the
  cache and lets the server refuse a stale change (`write_rejected`).
- The cache (`vault.json`, version 3) holds the server's own cipher objects; the agent keeps it
  parsed in memory, writes it through, and derives the personal login items from it
  (`local-state.md` section 3, `state-store.md`). What a write does to the cache, per kind of
  write, is `local-state.md` section 7.
- A failed sync leaves the previous cache untouched: the cache is replaced as the last step. A
  read never waits for a sync or a write: it sees the cache before it or after it.
- Syncs and writes of one profile run one at a time in the agent; one that waited 45 seconds is
  exit 18 (`state_busy`). A `vault sync` joins a sync that is already running
  ([section 3.6](#36-tyr-vault-sync)).

### 9.3 The periodic sync

D5 and D6 of #44; the timing policy is pure code of `tyr-vault` (`crate-layout.md` section 4),
and #197 implemented it. Per profile, with the keys of `agent.sync` ([section 13.2](#132-keys)):

- **One sync, three triggers.** The timer, a notification and `tyr vault sync` run the same sync
  with the same cache rule. There is no fetch or patch of one object.
- **At start and after a login.** A profile with a session syncs when the agent starts; `auth
  login` runs the first sync itself.
- **The interval.** The next periodic sync is due `agent.sync.interval` (default `1h`, at least
  `5m`, at most `24h`) after the end of the last successful sync of any trigger: a `tyr vault
  sync` or a notification sync moves the timer.
- **After a failure** the sync is tried again after `agent.sync.retry.min` (default `1m`), then
  twice that, doubling up to `agent.sync.retry.max` (default `1h`), and stays there until one
  succeeds. A success, of any trigger, resets the backoff. A rate limit (`429`) counts as a
  failure. A retry never comes sooner than the backoff says, so an agent that is offline for
  hours does not spin.
- **Jitter.** Every wait of the timer and of the backoff is lengthened by a random 0 to 10 per
  cent, fixed and not configurable, so that agents do not sync in step.
- **The wall clock is looked at too.** The agent looks at least every 60 seconds and runs the
  sync when the wall clock says it is due, so one that became due across a suspend, where the
  monotonic clock stands still, runs within about a minute. A wall clock set backwards leaves the
  monotonic wait.
- **A failed `tyr vault sync`** leaves the schedule as it was, unless a tick was dropped for it:
  then it counts as the failed run of the timer, without being reported in `vault status`. A
  rejected session stops the background sync whoever asked.
- **The sync inside a write** (`local-state.md` section 7) counts like a `tyr vault sync`: a
  success moves the next periodic sync and resets the backoff, a failure leaves the schedule as it
  was, and a rejected session stops the background sync. It is not reported as a `last_success` or
  a `last_failure` of `vault status`, which are the background runs.
- **A tick that finds a sync running or waiting** for its profile is dropped: that sync is the
  sync. A tick that cannot start within 45 seconds behind a write is skipped and the timer goes
  on; it is not a failure.
- **It runs locked.** A sync needs the session, not the key, and never restarts the idle timer.
- `agent.sync.enabled = false` turns the timer off: the interval and the sync at start, and
  nothing else. `tyr vault sync` and the syncs of the write commands still run, and so does the
  notification channel; a failed sync that a notification asked for is still retried with
  `agent.sync.retry.*` until one succeeds. `last_success` and `last_failure` are kept and shown
  although the state is `off`.
- **A failure is logged and kept** (D8): the agent logs the kind, at `warn`, with no SECRET or
  PRIVATE value, and keeps the time and the kind of the last one for `tyr vault status`, and
  whether the sync is failing now for `tyr auth list`. No
  command fails or warns because a background sync failed.

### 9.4 The sync on a notification

D6 and D11 of #44, `TM-NET-8`; the wire contract of the channel is `bitwarden-contracts.md`'s
(#190) and #198 implemented this. Per profile, with the keys of `agent.notifications`.

- **The connection** is opened when the agent starts with a session and after a login, and is
  held while the vault is locked.
- **A notification that says the vault changed schedules one ordinary sync.** Nothing of its
  payload is used beyond its type: it never selects what is fetched, changed, deleted or shown
  (`TM-NET-8`). Notifications `tyr` does not use are ignored.
- **Debounce.** The sync starts `agent.notifications.debounce` (default `2s`) after the first
  notification of a burst; those that arrive before it starts are absorbed into it.
- **The minimum gap.** Two syncs started by notifications are at least
  `agent.notifications.min_gap` (default `30s`) apart, start to start: the sync is due at the
  later of the debounce and the end of the gap. A notification that arrives while a sync runs
  gives exactly one more, after both the end of that sync and the gap. A sync that starts after a
  notification, whoever asked for it, stands for it; if it fails, the failure counts as one of the
  background and is retried. Neither wait has jitter. The server therefore cannot make the agent
  sync more often than once per gap.
- **A logout pushed by the server** only schedules a sync (P15 of #192). The session ends when the
  token refresh of that sync is rejected (9.5), never on the word of a notification.
- **`tyr`'s own writes** are skipped: a notification of a sync type whose `ContextId` is the
  device identifier of the account schedules nothing (`bitwarden-contracts.md` section 23.4). A
  logout is never skipped. In its place, a write whose outcome is unknown, or that the server
  accepted while the cache could not be updated, asks for one debounced sync itself, unless the
  channel is switched off.
- **The channel is optional** (D11). When it cannot connect (disabled on the server, a proxy that
  refuses the upgrade) or drops, the periodic sync goes on, no command fails, and the agent tries
  again after `agent.notifications.retry.min` (default `5s`), doubling up to
  `agent.notifications.retry.max` (default `5m`), with the jitter of 9.3. A connection held when
  it stayed open for 45 seconds after the handshake, and only that resets the backoff.
  `tyr vault status` shows `unavailable` meanwhile.
- **Nothing missed is replayed** (#190): every successful connection, the first included, counts
  as one notification.
- `agent.notifications.enabled = false` turns the channel off; the timer is not affected. With
  both switches off the agent uses the network for commands only.

### 9.5 What stops the background work

| Event | Background sync | Notification channel | Commands |
| :-- | :-- | :-- | :-- |
| `tyr vault lock`, the idle timeout | goes on | stays open | reads and writes need an unlock |
| `tyr auth logout` | stops | closes | `not_logged_in` |
| A rejected refresh token, or a `profile.key` that no longer matches the session | **stops until the next login** (`stopped` in `tyr vault status`) | closes | the reads keep serving the cache; `tyr vault sync` and the writes are exit 6 (`session_expired`); `tyr auth logout`, then `tyr auth login` |
| An unsafe state, or an unreadable account or session (S4 of #193) | a run makes no request, is recorded as the last failure and is retried with the backoff, so a repaired state resumes on its own | closes | exit 22 |
| The switch of its table is `false` | off (the timer) | off | unchanged |
| The agent exits | stops | closes | exit 11 |

A network failure, a rate limit and a server error stop nothing: they are retried with the
backoff.

## 10. Acceptance scenario

`docs/architecture/cli-acceptance.sh` is the pass condition of the `v0.1.0` epic (login, unlock,
sync, list, get, and the item's TOTP code, scripted) and, from `v0.3.0`, of the write commands (#43
D12, #140) and, from `v0.4.0`, of the background sync (#44, #199). It is `#!/bin/sh`, POSIX, `set
-eu`, with the executable bit set. CI runs it (#39) through `tests/live/run.sh` against a throwaway
vaultwarden, once per account (`just acceptance`).

It uses `jq`, `oathtool(1)`, and `check-jsonschema` (to validate `--json` output against the
schema). The write pass also needs another client, `tests/live/other_client.py` (Python, written
without `tyr-crypto`), named by `TYR_ACC_OTHER_CLIENT`: it signs in on its own, decrypts what `tyr`
wrote, and creates, changes and deletes items behind `tyr`'s cache. The background pass also needs
`libfaketime` (Linux; the dev shell names it in `TYR_ACC_FAKETIME_LIB`) and the stand-in for an old
agent, `tests/live/old_agent.py`, named by `TYR_ACC_OLD_AGENT`. The script takes the server URL and
the fixture values from documented environment variables, starts `tyr-agent` itself on a temporary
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
| Second account | A second account of the same server, with TOTP, signed in as the profile `work` |
| `blob` | One login item stored as one encrypted blob (`bitwarden-contracts.md` section 22), with a username, a password, a TOTP seed, notes and two URIs, the first with the exact match rule, in the folder. Its key is an item key on the PBKDF2 account and the user key on the Argon2id one |

The scenario is run twice: once against a PBKDF2 account and once against an Argon2id account.
Each run takes the other account as its second one.

Steps, in order:

1. `vault status --json`, `auth login` and `vault sync` before the agent starts are exit 11, and
   stdout stays empty. Still with no agent and no account, `password generate` gives the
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
17. **By notification** (the background pass, steps 17 to 20, adds at most two minutes per
    account). The agent is restarted with `agent.sync.enabled = false` and
    `agent.notifications.min_gap = "10s"`, so only the channel can start a sync. `vault status`
    shows it locked, and the script waits for the sync of the connection. After the unlock the
    other client creates, renames and deletes an item; each time, within 30s, `vault status` shows
    `notifications: connected` and a newer last sync, and `item get` and `item list` show the
    change. No `vault sync` runs. Then, locked, the other client creates an item: a background sync
    succeeds while the agent is locked, and the item is there after the unlock.
18. **Restart.** The other client creates an item while the agent is stopped. The agent is started
    with `agent.notifications.enabled = false` and `agent.sync.interval = "5m"` under
    `libfaketime`; it comes back locked, syncs before any unlock, and the item is there after it.
19. **By timer.** The other client creates an item, which `item get` does not find. The script
    moves the agent's wall clock 360s ahead (past the interval and its jitter; the monotonic clock
    is left alone), and within 90s the periodic sync brings it: the agent looks at the wall clock
    at least every 60s ([9.3](#93-the-periodic-sync)). This proves the interval against the wall
    clock, not 5 real minutes.
20. **An old agent.** The agent is stopped and the stand-in answers `hello` with protocol 1:
    `vault status`, `vault unlock` and `vault sync` are exit 12, and each connection carried the
    `hello` line and nothing else. The agent is started again.
21. **Two profiles** (steps 21 to 25). The agent is restarted as in step 17, so only the channel
    syncs. The other account of the fixture signs in as the profile `work`; `auth list` shows
    `default` and `work`.
22. The other client creates an item in the account of `default`: `default` gets it, and `work`
    starts no sync for 12s, longer than the gap and the debounce, and does not show it. The same
    the other way round.
23. `vault lock` of `work` leaves `default` unlocked; `vault lock --all` locks both.
24. After a restart of the agent both profiles are listed, logged in and locked, and each unlocks.
25. `auth logout` of `default` leaves `work` logged in, unlocked and with its items; `default`
    signs in again, and `auth logout --all` signs both out: `item list` is exit 3 for each.
26. Nothing written to stderr, and nothing in the agent's log, holds a master password or an item
    secret the script supplied or generated.

Every wait of the background pass polls for its condition until a deadline, and a failure names
what it waited for and the last `vault status`.

Every `--json` output of a step is validated against the schema.

Not covered by the script, and left to the feature issues: exit 6 (session expired), exit 7
(server unreachable), and for the writes a rate limit, an unknown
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
- Shipped systemd or launchd units, socket activation and the `tyr agent` noun: done in `v0.5.0`
  (#59). Not done: system-wide units and other service managers (OpenRC, runit, s6).
- Not in `v0.4.0` (#44): a staleness warning or a sync on read; a reload of the configuration
  without a restart; events pushed from the agent to a CLI connection (`ipc-contract.md` section
  9); offline or queued writes; fetching one object on a notification; desktop notifications; a
  command that removes a profile.
- Clipboard support, command aliases, a pager. Shell completions and man pages: done in `v0.5.0`
  (#61, sections 3.29 and 3.30); completing item and folder names is not done.
- Custom fields on items, Windows. Several accounts: delivered in `v0.4.0` as profiles (#66, #208,
  [section 14](#14-profiles)).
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
  create then duplicates. A rejected write keeps the queue of its profile across two requests (the
  write and its sync), so a waiting sync or write can meet `state_busy`. The three input paths of
  `item create` and `item edit` must keep one validation (3.19).
- One attempt at `auth login` and under `--password-stdin` means a typo in the master password
  fails the whole command.

## 12. What other documents own, and references

| Topic | Owner |
| :-- | :-- |
| Socket path, framing, request set, agent lifecycle | #5, and #192 for protocol 2 (`ipc-contract.md`) |
| What serialises changes of the state, the account stamp, the upgrade of a `v0.3.0` state directory | #193 (`local-state.md`) |
| The wire contract of the notification channel | #190 (`bitwarden-contracts.md`) |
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

- `docs/architecture/ipc-contract.md`, sections 2 to 9.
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
  written dotted (`cli.log_level`, `agent.sync.interval`).
- **Two readers** from `v0.4.0` (D7 of #44, replacing the rule of #48 that only `tyr` reads it).
  `tyr` reads it on every command that loads it (13.4) and uses the `cli` and `pinentry` tables.
  `tyr-agent` reads it **once, at start**, and uses the `agent` table and the `agent` tables of the
  profiles only ([13.8](#138-the-agent-and-the-file)). The code that knows the `cli` and
  `pinentry` keys is not linked into the agent (`crate-layout.md` section 5).
- The writers are the person and `tyr config set` / `tyr config unset`. The agent never writes it.
- An absent directory or file is not an error: every key has its default.
- It holds no secret. The path is PRIVATE like the state paths (`TM-LEAK-2`): `tyr config path`
  prints it, it is logged at debug level only, and no error or warning carries it. Values read
  from the file are never echoed in an error or a warning.

### 13.2 Keys

| Key | Type | Values | Default | Environment |
| :-- | :-- | :-- | :-- | :-- |
| `agent.idle_timeout` | duration | at least `1s` | `15m` | none |
| `agent.notifications.debounce` | duration | `1s` to `1m` | `2s` | none |
| `agent.notifications.enabled` | boolean | `true`, `false` | `true` | none |
| `agent.notifications.min_gap` | duration | `10s` to `1h` | `30s` | none |
| `agent.notifications.retry.max` | duration | at most `1h`, and not below `retry.min` | `5m` | none |
| `agent.notifications.retry.min` | duration | at least `1s` | `5s` | none |
| `agent.ssh.background_dialog` (`v0.6.0`) | string | `confirm`, `all`, `none` | `confirm` | none |
| `agent.ssh.confirm.fingerprints` (`v0.6.0`) | array of strings | at most 64 `SHA256:` fingerprints | `[]` | none |
| `agent.ssh.confirm.folders` (`v0.6.0`) | array of strings | at most 64 folder names or ids | `[]` | none |
| `agent.ssh.enabled` (`v0.6.0`) | boolean | `true`, `false` | `true` | none |
| `agent.sync.enabled` | boolean | `true`, `false` | `true` | none |
| `agent.sync.interval` | duration | `5m` to `24h` | `1h` | none |
| `agent.sync.retry.max` | duration | at most `24h`, and not below `retry.min` | `1h` | none |
| `agent.sync.retry.min` | duration | at least `10s` | `1m` | none |
| `cli.default_uri_match` | string | `domain`, `host`, `starts_with`, `exact`, `never` | `domain` | none |
| `cli.fuzzy_match` | boolean | `true`, `false` | `false` | none |
| `cli.log_level` | string | `error`, `warn`, `info`, `debug`, `trace` | `warn` | `TYR_LOG` |
| `cli.picker` | boolean | `true`, `false` | `false` | none |
| `pinentry.args` | array of strings | at most 32 strings, none with a NUL byte | `[]` | none |
| `pinentry.program` | string, or (`v0.6.0`) a table of `tty` and `gui` | absolute paths: start with `/`, no NUL byte | unset (no pinentry) | none |

- **The `agent` table** (D7 of #44, P5 and P6 of #192) holds the settings of `tyr-agent`:
  durations and switches (from `v0.6.0` also the SSH settings of
  [`ssh-agent-contract.md`](ssh-agent-contract.md) section 11, which `TM-DISK-10` admits). No key of
  it names a program, a file path, a host or a URL (`TM-DISK-10`). In the file the keys are nested
  tables:

  ```toml
  [agent]
  idle_timeout = "15m"

  [agent.sync]
  enabled = true
  interval = "1h"

  [agent.sync.retry]
  min = "1m"
  max = "1h"

  [agent.notifications]
  enabled = true
  debounce = "2s"
  min_gap = "30s"

  [agent.notifications.retry]
  min = "5s"
  max = "5m"
  ```

- **A duration** is a TOML string: an integer with a unit `s`, `m` or `h`, such as `"90s"` or
  `"15m"`, with no sign, no fraction, no space and no second unit; zero is refused everywhere.
  The same text is the value of `config set` and of the JSON documents. A TOML integer or any
  other string is `config_invalid`. Durations are compared as lengths of time: `"60m"` and `"1h"`
  are equal.

- **`agent.idle_timeout`** is the idle timeout of `TM-MEM-2`: the key is dropped after that long
  without a successful use (`ipc-contract.md` section 8.4). Decided in #192 (P5): **the key is the
  only place it is set.** The flag `--idle-timeout` of `tyr-agent` is removed
  ([section 4](#4-starting-the-agent)); there is no precedence to remember. It has no upper bound:
  a long value is the person's choice, as it was with the flag.

- **`agent.sync.*`** are the periodic sync of [section 9.3](#93-the-periodic-sync) and
  **`agent.notifications.*`** the channel of [section 9.4](#94-the-sync-on-a-notification). The
  bounds are floors of `TM-NET-8`: the file cannot make the agent sync more often than every
  `5m` on its timer or every `10s` on notifications. `retry.min` above `retry.max` is refused.

- **A retry pair** is checked on the values in effect: `tyr config set` and `unset` that would
  leave a `retry.max` below its `retry.min` are exit 2 and write nothing.

- **Out of bounds** is refused by both readers: `tyr config set` with exit 2 and the list of
  what is accepted, `tyr` with `config_invalid` on every command that loads the file, and
  `tyr-agent` by not starting (exit 16).

- `cli.default_uri_match` is the rule of a URI that has none of its own ([section
  6](#6-item-selection-and-ambiguity)); it has no environment variable and no `regex` value, because
  a pattern needs a URI to be the pattern. The CLI sends it to the agent in each request that
  matches a URI, since the agent does not read the `cli` table.

- Precedence: the environment variable, then the table of the profile
  ([13.9](#139-tables-of-a-profile)), then the file's own table, then the default. `TYR_LOG`
  behaves as in `v0.1.0` in every other respect: a set but invalid value gives the default of the
  file or the built-in one, and one warning. `tyr-agent` takes its own log level from `TYR_LOG`
  alone, default `info`: `cli.log_level` is not its key.

- The `cli` table is for settings of the `tyr` binary and the `agent` table for those of
  `tyr-agent`.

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

- **Two pinentry programs** (`v0.6.0`). A string is the program of both situations. A table
  names them apart:

  ```toml
  [pinentry.program]
  tty = "/usr/bin/pinentry-curses"
  gui = "/usr/bin/pinentry-qt"
  ```

  `tty` is used when there is a terminal to draw on (the CLI: a controlling terminal can be
  opened; the agent: `ssh-agent-contract.md` section 10.2), `gui` otherwise. Either may be
  omitted, and there is no fallback between them: with no program for the situation the CLI
  behaves as with `pinentry.program` unset (a terminal prompt with a terminal, exit 10 without
  one), and the agent shows no dialog. `pinentry.args` go to both. Any other key in the table, or a
  value that is not an absolute path, is `config_invalid`. `config set` and `unset` take
  `pinentry.program.tty` and `pinentry.program.gui`; setting one while the other form is in the
  file is exit 2 and writes nothing. An older `tyr` answers `config_invalid` to the table form.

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

- Every command, except `tyr vault lock` (nothing on disk can prevent locking), `tyr config path`,
  and `tyr password generate`, `tyr completion generate` and `tyr man generate` (they read nothing
  from the user's files). `--help` and `--version` do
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

A reload of the file by a running agent (a changed value takes effect at the next start); a
per-profile `cli.log_level` or pinentry setting; one configuration file per profile; a `--config`
flag or `TYR_CONFIG`; a system-wide file; includes; `config edit`, `config reset`; moving the
account settings out of `account.json`; a `version` field. Until `v0.3.0` this list also held
"`tyr-agent` reading the file" and "an `agent` table": D7 of #44 removed both.

### 13.8 The agent and the file

D7 of #44, R2 and R3 of #191, `TM-DISK-10`. Delivered by #194 and #197.

- **Once, at start.** `tyr-agent` reads the file after it hardened itself and before it touches
  the state or the socket. A changed value takes effect at the next start; there is no reload and
  no signal that causes one.
- **By the read rule of 13.3**, the same code as the CLI's (`tyr-config-file`): the same path
  rule, the same checks of the directory, the file and a followed link, the same 64 KiB.
- **It uses** the `agent` table and, from #208, the `agent` table of each profile (13.9), and,
  from `v0.6.0`, the `pinentry` table, for the dialogs of the SSH sockets, and nothing else. Before
  #208 `profile` was an unknown table for both readers; what the next bullets say of the tables of a
  profile came with #208. It never uses, type-checks or keeps the `cli` table or the `cli` table of
  a profile. Until `v0.5.0` the same held for `pinentry`: the key that names a program did not reach
  the process that holds the user key. From `v0.6.0` the worker starts that program (`TM-ACTOR-8`).
  A defect of the `pinentry` table does not stop the agent: it logs a warning and shows no dialog.
- **What stops it** ([section 4](#4-starting-the-agent), exit 16): a file that is unsafe;
  unreadable, over 64 KiB, not UTF-8 or not TOML; `agent`, `agent.sync`, `agent.sync.retry`,
  `agent.notifications`, `agent.notifications.retry` or a profile's `agent` that is not a table;
  a known key of them of the wrong type or out of bounds; a `retry.min` above its `retry.max`;
  `profile` that is not a table, a profile name that is not valid (13.9), or more than 8
  profiles with an `agent` table. No usable `XDG_CONFIG_HOME` and `HOME` is the same failure.
- **What does not stop it**: an absent file or directory; an unknown key or table (one warning in
  its log per key, with the key name, at `warn`); anything in the `cli` and `pinentry` tables. The
  agent can therefore start on a file that every `tyr` command refuses with `config_invalid`; the
  CLI tells the person.
- **`tyr config set` and `tyr config unset` of a key the agent reads** (`agent.*`, and
  `profile.<name>.agent.*`) write the file as for any key and add one warning on stderr: `restart
  tyr-agent for this to take effect`. The CLI does not ask the agent whether it runs and never
  restarts it.
- `tyr config list` and `tyr config get` report the file and the defaults, not the running agent:
  after an edit without a restart they differ from what the agent uses. `tyr vault status` reports
  the idle timeout in effect.

### 13.9 Tables of a profile

Added by #66 (M6). The file stays one file. A profile may
override some keys in tables of its own:

```toml
[profile.work.agent]
idle_timeout = "5m"

[profile.work.agent.sync]
interval = "15m"

[profile.work.cli]
default_uri_match = "host"
```

- `[profile.<name>.agent]` may set every key of the `agent` table, with the same types and
  bounds, nested the same way. `[profile.<name>.cli]` may set `default_uri_match`, `picker` and
  `fuzzy_match`. **Never** `cli.log_level` and never a key of `pinentry`: `log_level` or any other
  key in a profile's `cli` table, and a `pinentry` table in a profile, are unknown keys (a
  warning, ignored).
- `<name>` is a profile name ([section 14](#14-profiles)), `default` included. A name of another
  shape is `config_invalid`. A table for a profile that never logged in is allowed and is
  validated like the others.
- **Lookup**, per key: the environment variable where the key has one, then the table of the
  selected profile, then the file's own table, then the default. A profile's `retry.min` and
  `retry.max` are checked against each other after the lookup.
- On the command line the key is written in full: `tyr config set profile.work.agent.idle_timeout
  5m`, `tyr config unset profile.work.cli.picker`. `config set` and `unset` write the key they
  are given and ignore `--profile`.
- `tyr config get <key>` and `tyr config list` report the effective value **for the selected
  profile** (`--profile`, `TYR_PROFILE`, else `default`), with the source `profile` when it comes
  from that profile's table. `config list` lists the base keys only, one line each; an override
  key may also be asked by its full name, and then reports what the file holds for it.
- The agent validates every `profile.<name>.agent` table at start, also for a profile that is not
  logged in, and a wrong one stops it (13.8).

## 14. Profiles

Added by #66 (M1 to M11): several accounts in one agent, delivered by #208.

- **A profile is one account under a name.** The account of `v0.1.0` to `v0.3.0` is the profile
  `default`; its files stay where they are, so an upgrade needs no migration and no new login
  (`local-state.md`). A script that never names a profile behaves as before. From `v0.5.0` the
  files of `default` move to `profiles/default/` by
  themselves ([section 16](#16-what-changes-in-v050-for-a-person-or-a-script)).
- **Selection** (M2), new: the global flag `--profile <NAME>`, else the variable `TYR_PROFILE`
  when set and not empty, else `default`. There is no stored current profile and no command that
  switches one: two terminals can use two profiles at once. An invalid name is exit 2.
- **A name** (M3) is 1 to 32 characters of `a-z`, `0-9`, `-` and `_`, starting with a letter or a
  digit. A valid name is PUBLIC (`threat-model.md` section 7): it appears in errors, warnings and
  the agent's logs, so it should hold nothing sensitive. A text that is not a valid name is never
  echoed. An invalid `--profile` is always exit 2; an invalid `TYR_PROFILE` only for a command
  that uses the selection (not `config set`, `unset`, `path`, `auth list`, `password generate` or
  anything with `--all`). An empty `TYR_PROFILE` is unset.
- **Hints.** When `--profile` or `TYR_PROFILE` selected a profile, every `Run:` hint of an error
  or a warning that names a command of `auth`, `vault`, `item` or `folder` repeats it (`Run: tyr
  --profile work auth login`). With no selector the messages are unchanged. So the warning of a
  stale cache ([section 3.18](#318-the-write-commands-in-common)) then reads `Run: tyr --profile
  work vault sync`.
- **Errors name the account** (#241). When `--profile` or `TYR_PROFILE` selected a profile
  (`default` included), an error about that profile says `the profile <NAME>` in its sentence, and
  the `--json` error document has the key `profile`. Warnings are not reworded.
  - **Named:** every error from the account once the request reaches the profile: login and session
    (`already_logged_in`, `not_logged_in`, the account that changed during a prompt, `auth login`
    and its first sync), password and two-factor, lock, server, rate limit, sync, state (busy, not
    synced, `state_unsafe`, `state_unreadable`), writes, item and folder errors, `unsupported`,
    `client_version_refused`, an `internal` the agent answered and, from `v0.5.0`, the
    `agent_version_mismatch` the agent answered. A state error names the selected profile although
    the defect may be in the state directory all profiles share.
  - **Not named:** usage, configuration, pinentry, `prompt_required`, `cancelled`,
    `agent_unavailable`, the `agent_version_mismatch` that `tyr` finds itself (another protocol
    version, or a request the agent does not know), too many profiles, `auth list`, anything with
    `--all`, and a failure inside `tyr` itself.
  - **Examples:** `wrong master password for the profile work. Run the command again.`, `cannot
    reach the server of the profile work. Check the network, then run: tyr --profile work vault
    sync`, `no item matches in the profile work. Run: tyr --profile work item list`, `the agent was
    upgraded while it was running and cannot serve the profile work. Run:
    tyr agent restart`.
  - With no selector the messages are unchanged and there is no `profile` key, but for the case
    below.
- **Signed out of `default`, signed in elsewhere** (#241). When `default` is `not_logged_in` and
  another profile is logged in, whether `default` was selected or not, the message is `the profile
  default is not logged in; logged in: home, work. Select one with --profile <NAME>, or run: tyr
  auth login --server <URL> --email <ADDR>` (the `Run:` rule above applies), with `"profile":
  "default"`. `tyr` learns it with one `profiles` request, which it waits for at most 500
  milliseconds. When that fails, is late or finds no other login, the message is the one for a
  signed-out profile: unchanged with no selector, named with `default` selected. The code and the
  exit number never change.
- **Prompts.** The master password and two-factor prompts name the profile, `default` included.
- **Creating one**, new: `tyr auth login --profile <NAME>` creates the profile when it does not
  exist. One agent holds at most 8; a ninth login is exit 2 with `tyr: this agent already holds 8
  profiles. Log in under an existing one.` The same account may be logged in under two profiles;
  each has its own device identifier. A logout keeps the profile, its server and its email, as
  today; there is no command that removes one.
- **All live at once** (M1, M4). Every profile that is logged in has its own session, cache, key,
  idle timer, background sync and notification channel, and is locked or unlocked on its own. A
  command never disturbs another profile, and a slow sync of one never delays another.
- **No selector means `default`** (M5). When `default` is logged out the command is
  `not_logged_in` (exit 3), also when another profile is logged in: `tyr` never picks one. No new
  error code.
- **Commands that reach every profile**, new: `tyr vault lock --all`, `tyr auth logout --all` and
  `tyr auth list` (sections 3.5, 3.2 and 3.27). Each of the first two is exclusive with
  `--profile` (exit 2); with `TYR_PROFILE` set, `--all` wins.
- **Configuration** (M6): one file, with the tables of [section 13.9](#139-tables-of-a-profile).
- **Commands without a profile**: `tyr password generate`, `tyr config path`, `tyr config set`
  and `tyr config unset` ignore the selection. `tyr config get` and `tyr config list` use it for
  the lookup only.
- A second agent on another socket (`TYR_AGENT_SOCK`), with a state directory of its own, stays
  possible and is unrelated to profiles.

Risks: a screen-lock hook that runs plain `tyr vault lock` locks only `default` once a second
profile exists, so it must say `--all`; with only a named profile logged in, every command without
a selector is exit 3; and one agent holds up to 8 keys (`threat-model.md`, amended for #66).

## 15. What changes in `v0.4.0` for a person or a script

Every change a user or a script can notice, in one place, for the upgrade notes of the close-out
(#200). "Story" is the issue that delivers it.

**Breaking.**

| Change | Before (`v0.3.0`) | From `v0.4.0` | Story |
| :-- | :-- | :-- | :-- |
| The agent and the CLI are upgraded together, and the agent is restarted | protocol `1` | protocol `2`; exit 12 on every command until the agent is restarted ([section 4](#4-starting-the-agent)) | #194 |
| `tyr-agent --idle-timeout` | sets the idle timeout | removed: the agent exits 2. Use `tyr config set agent.idle_timeout <DURATION>` and edit the unit file | #197 (#194 if it takes the configuration read) |
| `tyr vault status` with no agent | exit 0, `"agent": "unreachable"` | exit 11 | #194 |
| `tyr vault status` with an agent of another version | exit 0, `"agent": "incompatible"` | exit 12 | #194 |
| The `vault_status` document | has `agent` | `agent` is gone; `background_sync` and `notifications` are added ([section 7](#7-output)) | #194 |
| `tyr vault sync`, `tyr auth status`, `tyr auth logout` with no agent | work | exit 11 | #194 |
| `tyr item delete <id>`, `tyr item restore <id>`, `tyr folder delete <id>` with no agent | work | exit 11 | #196 |
| Logging out with a broken agent | `tyr auth logout` works | start an agent, or remove the state directory | #194 |
| A second `tyr-agent` on the same state directory | starts | refuses to start, exit 1 | #196 |
| A configuration file that is unsafe or invalid in a table the agent reads | the agent starts | the agent exits 16 | #197 |

**Behaviour.**

| Change | Before | From `v0.4.0` | Story |
| :-- | :-- | :-- | :-- |
| The agent uses the network on its own | never | a sync at start and every hour, and a held notification connection, also while locked | #197, #198 |
| The agent reads `config.toml` | never | once at start; `tyr config set` of an `agent` key warns that a restart is needed | #197 |
| Order of the checks | state (22), not logged in (3), not synced (14) before the agent | the agent first: with none, exit 11 replaces 3, 14 and 22 | #194, #195, #196 |
| Exit 18 (`state_busy`) | any command that took the state lock, a login, a logout, an unlock and a read with a prompt included | `vault sync` and the write commands only; a new message | #196 |
| `tyr auth logout` | waits up to 45 seconds behind a sync or a write | never waits; the interrupted command ends as exit 3, or 21 when its change was on its way | #196 |
| `tyr vault sync` while a sync runs | waits, then syncs again | joins the running sync and reports it | #194, #197 |
| A slow command | silent | `waiting for the server...` on stderr after 5 seconds, on a terminal only | #194 |
| A write command killed after it sent its request | the write stops with the command | the agent completes the write and the cache update | #196 |
| A lost agent during a write | exit 11 | exit 21 (`outcome_unknown`) when the request had been sent | #196 |
| `tyr auth login` without a second factor | the KDF runs twice | once (twice with a second factor) | #194 |
| `--ca-file` | read by `tyr` | read by the agent, from the absolute path | #194 |
| `TYR_STATE_LOCK_WAIT_MS` (tests only) | read by `tyr` | read by `tyr-agent` | #196 |
| A stale cache | only as old as the last `vault sync` | refreshed in the background; `tyr vault status` shows a failing refresh, the reads never do | #197 |

**Prompts.** The master password and two-factor prompts name the profile, `default` included
(`Master password (default): `, and the same in the pinentry dialogues). A script that matches the
old text has to change. Profile names appear in the logs and in errors.

**The first line of `vault status`** is `profile: <name>` (#243), so a script that reads the human
output by line number has to change.

**New, additive.** The keys of the `agent` table (13.2); the fields `background_sync` and
`notifications` of `vault_status`; with #243, `profile` of `vault_status` and `sync_failure`,
`sync_stopped` and `notifications` of `auth_list`; and, with #208: `--profile`, `TYR_PROFILE`, `tyr
auth list`, `tyr vault lock --all`, `tyr auth logout --all`, the tables of a profile, the source
`profile` in `config_get` and `config_list`, and the document `auth_list`.

**Unchanged.** Every other command, flag, output, `--json` document, error `code` and exit
number; the prompts of an item; the state files, so an
upgrade needs no new login and no new sync (`local-state.md`, #193). No exit number is added.

## 16. What changes in `v0.5.0` for a person or a script

Designed in #237, delivered by #240:

- **The files of `default` move** from the state directory to `profiles/default/`. The agent does
  it at its first start: restarting it is all an upgrade needs, with no new login.
- **A downgrade is manual**: stop the agent and move `account.json`, `session.json` and
  `vault.json` back into the state directory. A `v0.4.0` agent started without that sees `default`
  as logged out (`local-state.md` section 9).
- **A third binary**, `tyr-agent-worker`, is installed beside `tyr-agent`, which does not start
  without it. A person never runs it.
- **A `default` with a `session.json` and no `account.json`** shows as logged out instead of exit
  22, except at `auth login`; `auth logout` does not remove that file (`local-state.md` section
  2.1).

Delivered by #59:

- **A new noun, `tyr agent`** (section 3.31), and service units in the release archives. The exit
  11 and 12 messages name it.
- **The default socket path on macOS moves** to `~/Library/Application Support/tyr/agent.sock`
  (`ipc-contract.md` section 3). An agent left running across the upgrade is not found (exit 11,
  and the new agent reports the state directory in use): stop it first.

Delivered by #61:

- **Two new nouns**, `tyr completion generate` and `tyr man generate` (sections 3.29 and 3.30).
- **Release archives gain `share/`**: completion scripts for bash, zsh and fish and the man pages,
  `tyr-agent(1)` included.

Delivered in the CLI by #241:

- **Errors name the account** ([section 14](#14-profiles)). With `--profile` or `TYR_PROFILE` the
  sentences of account errors change, so a script that matches the text of a message must match
  `code` instead; the `--json` document gains `profile`. With no selector only `not_logged_in` of
  `default` changes, and only when another profile is logged in.
