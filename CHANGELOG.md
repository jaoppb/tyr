# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `tyr-gui`, a graphical client built on gpui, starts (#285, #286): its window logs a profile in
  (with the code of a second factor), unlocks it, locks it, syncs it and logs it out, and follows
  what the agent says of the profile. It shows the vault: the items by folder and by search, the
  trash, one item, and its password and verification code when asked for. The username and the
  password can be copied by a button, and the username, a password that is shown, a website and
  the folder by selecting them with the pointer. The clipboard is cleared 30 seconds later, and at
  once for a lock, a log-out, another account, the close of the window and the exit of the program.
  That is best effort (`TM-LEAK-8`): only a value that is still on the clipboard unchanged is
  cleared, on Wayland when the window is next in front, a clipboard manager may have kept it, and a
  program that ends by a panic or a signal clears nothing. The accounts the agent
  knows are listed, to move between them and to log one more in. A narrow window shows fewer
  columns of the vault at a time, and every control is reached with the keyboard. A `/` in the
  name of a folder puts it under another in the sidebar, and a folder shows the items of the
  folders under it too. With no agent running, the window offers to start one, as
  `tyr agent start` does. It takes `--help` and `--version`, and logs to stderr at the level of
  `TYR_LOG`. It is work in progress, and
  its windows say so: nothing of a vault can be changed from it yet. `just gallery` shows every
  component with made-up data. It reaches an account only through the agent, as `tyr` does, and no
  release archive ships it.

## [0.5.0] - 2026-12-29

### Security status

`tyr` is pre-1.0 and has had no security audit. The threat model is
[docs/architecture/threat-model.md](docs/architecture/threat-model.md).

Protections not delivered yet (`TM-REL-3`):

- `TM-DISK-8`: OS keyring for the refresh token (best-effort, Linux and macOS). The refresh token
  stays in a state file only the user can read.
- `TM-SSH-1` to `TM-SSH-4`: SSH agent constraints (mandatory, Linux and macOS), due in `v0.6.0`.
  There is no SSH agent yet.

Protections absent or best-effort per platform (`TM-MEM-13`):

| Protection | Linux | macOS |
| :-- | :-- | :-- |
| `TM-MEM-9` `mlock` on key pages | best-effort: can fail under `RLIMIT_MEMLOCK` | best-effort: can fail under `RLIMIT_MEMLOCK` |
| `TM-MEM-10` `MADV_DONTDUMP` on key pages | best-effort: `madvise` can fail | absent: macOS has no `MADV_DONTDUMP` |

On macOS a hung `tyr-agent-worker` can outlive a `tyr-agent` that was killed, with its user key.

Other platforms are not supported: they do not build. The `info` line each `tyr-agent-worker` logs
at start states the outcome of `TM-MEM-9` and `TM-MEM-10` on the running system.

Each account now runs in a process of its own, which is not a security boundary: every process
runs as your user and there is no sandbox. The process that holds a user key also talks to the
server, parses its answers and stays on the network while the vault is locked. `tyr-agent` itself
passes master passwords and decrypted answers through its memory.

### Upgrading from 0.4.x

1. Stop the running agent **before** you replace the programs. On macOS this is required: the
   default socket moved, so a new `tyr` does not find an old agent (exit 11), and a new agent
   reports the state directory in use. An agent of 0.4.x cannot be stopped with `tyr agent stop`:
   press `Ctrl+C` in its terminal, send it `SIGTERM`, or stop your own service unit with your
   service manager.
2. Install `tyr`, `tyr-agent` and `tyr-agent-worker` together, all three in one directory:
   `tyr agent start` and `install` use only the `tyr-agent` beside `tyr`, and `tyr-agent` does not
   start without the worker beside it.
3. Start the new agent with `tyr agent start`, or `tyr agent install` to have it started at login.
   `install` refuses (exit 2) a `tyr-agent.service` or `tyr-agent.socket` in
   `~/.config/systemd/user` (macOS: `io.github.jaoppb.tyr-agent.plist` in
   `~/Library/LaunchAgents`) that `tyr` did not write; `--force` replaces it.
4. No new login and no new sync are needed. At its first start the new agent moves the files of
   the `default` profile to `profiles/default/` in the state directory.
5. Check what matches the text of error messages: with `--profile` or `TYR_PROFILE` it changed.
   Match `code` instead.

**Going back to 0.4.x is manual.** Stop the agent (`tyr agent uninstall` first, if you installed
the units). Move `account.json`, `session.json` and `vault.json` from `profiles/default/` back into
the state directory, then start the old agent. An agent of 0.4.x started without that shows
`default` as logged out. If an older agent signed in again after the upgrade, the new one moves
nothing, keeps `profiles/default/` and logs a warning until you remove the old files.

### Known problems

- Notifications over TLS were tried only against a Vaultwarden that serves TLS itself with a
  private CA, not behind a reverse proxy or with a public certificate authority. If the channel
  cannot connect, `tyr vault status` shows `unavailable` and the periodic sync goes on.
- An agent that is slow to answer is reported as not running (exit 11). It was seen once, on a
  heavily loaded machine; the cause is not proven. Run the command again (#265).
- `tyr agent install` and the service units were never tried in a real login session, after a
  reboot, on a real Nix install or on a Mac other than the CI runner.

### Added

- `tyr agent start`, `stop`, `restart` and `status` control the agent. `start` asks the service
  manager when a unit is installed and otherwise starts the `tyr-agent` beside `tyr`, detached.
  Apart from `tyr agent`, no command starts it; with the units installed the service manager also
  does, at login or at a command's first connection (#59).
- `tyr agent install` and `uninstall` write and remove a systemd user socket and service (Linux)
  or a launchd agent (macOS), with socket activation and start at login. The unit templates are
  in every release archive under `share/tyr/units/`.
- The agent has a `stop` request, announced as a capability; the protocol stays 2.
- Every account now runs in a process of its own. `tyr-agent` is a supervisor that starts one
  `tyr-agent-worker` per profile; the commands, the socket and the one `tyr-agent` you start are
  the same. A fault in one account's process leaves the others unlocked, and a `tyr vault lock`
  never waits on one: a worker that does not answer within a second is killed and started again,
  locked. This is not a sandbox (#66, #240).
- `tyr-agent-worker` is a third program in every release archive. Install it in one directory
  with `tyr` and `tyr-agent`: `tyr-agent` does not start without it beside it. You never run it
  yourself.
- `tyr-agent` logs the account events of each profile at its default level: sign-in, sign-out,
  unlock and lock at `info`, and a failed sign-in, sign-out, unlock, sync or write at `warn` with
  its error code, each with `profile=<name>`.
- `tyr completion generate <bash|zsh|fish>` prints a completion script and `tyr man generate <DIR>`
  writes one man page per command. Release archives carry both under `share/`, with a
  `tyr-agent(1)` page. Item, folder and profile names are not completed (#61).

### Changed

- **macOS: the default socket is now `~/Library/Application Support/tyr/agent.sock`**, not a
  directory in `$TMPDIR`. `TYR_AGENT_SOCK` and `XDG_RUNTIME_DIR` work as before, and Linux is
  unchanged.
- The exit 11 and 12 messages name `tyr agent start` and `tyr agent restart`.
- **The files of the `default` profile move to `profiles/default/`** in the state directory, by
  themselves, when the new agent first starts. See **Upgrading from 0.4.x** above.
- A `tyr-agent-worker` of another build than the running `tyr-agent`, as after an upgrade under a
  running agent, is exit 12: `the agent was upgraded while it was running. Run: tyr agent
  restart`.
- A `default` profile whose `session.json` is left with no `account.json` shows as logged out
  instead of failing with exit 22; only `tyr auth login` still reports it, and `tyr auth logout`
  does not remove that file.
- With `--profile` or `TYR_PROFILE`, errors about the account name the profile in their sentence
  (`wrong master password for the profile work.`), and the `--json` error document has a new
  `profile` key. Scripts should match `code`, not the text. With no selector, messages are
  unchanged, but for a signed-out `default` while another profile is logged in: the error now says
  so and lists the logged-in profiles. Codes and exit numbers are unchanged (#241).
- The `background sync failed` line of `tyr-agent` names the failure `code=`, not `kind=`.

### Fixed

- `tyr-agent` logged no `idle timeout: locked` line when a request such as `status` was the first
  to find the timeout passed (#238).
- The human line of an ambiguous match did not repeat `--profile` in its `Run:` hints (#241).
- A command run right after `tyr-agent` started could answer exit 11 (no agent): the socket file
  appeared a moment before the agent accepted connections. It now appears only once the agent
  listens (#231).
- An account with a CA file made one TLS handshake that `tyr` itself refused before every request
  and notification connection to a server with a private CA. The CA file is now tried first and
  the bundled roots only when its certificates are not accepted; the accepted certificates are the
  same. An account with a CA file whose server has a publicly trusted certificate now has that
  refused handshake instead (#230).
- With an unusable CA file, the notification channel is now not available, as requests already
  fail; it no longer connects through the bundled roots (#230).

## [0.4.0] - 2026-12-25

### Security status

`tyr` is pre-1.0 and has had no security audit. The threat model is
[docs/architecture/threat-model.md](docs/architecture/threat-model.md).

Protections not delivered yet (`TM-REL-3`):

- `TM-DISK-8`: OS keyring for the refresh token (best-effort, Linux and macOS). The refresh token
  stays in a state file only the user can read.
- `TM-SSH-1` to `TM-SSH-4`: SSH agent constraints (mandatory, Linux and macOS), due in `v0.6.0`.
  There is no SSH agent yet.

Protections absent or best-effort per platform (`TM-MEM-13`):

| Protection | Linux | macOS |
| :-- | :-- | :-- |
| `TM-MEM-9` `mlock` on key pages | best-effort: can fail under `RLIMIT_MEMLOCK` | best-effort: can fail under `RLIMIT_MEMLOCK` |
| `TM-MEM-10` `MADV_DONTDUMP` on key pages | best-effort: `madvise` can fail | absent: macOS has no `MADV_DONTDUMP` |

Other platforms are not supported: they do not build. The `info` line `tyr-agent` logs at start
states the outcome of `TM-MEM-9` and `TM-MEM-10` on the running system.

The agent now holds the user key in the same process that talks to the server and parses its
answers, and stays on the network while the vault is locked. There is no privilege separation
between those parts.

### Upgrading from 0.3.x

1. Replace both `tyr` and `tyr-agent`, then stop the running agent and start the new one. Until
   then every command that needs the agent ends with exit 12.
2. No new login and no new sync are needed: the state files are those of 0.3.x, and your account
   is the profile `default`.
3. Start the agent before anything that runs `tyr auth status`, `tyr auth logout`, `tyr vault
   sync`, `tyr vault status`, or `item delete`, `item restore` and `folder delete` by ID: they
   worked with no agent and now end with exit 11.
4. Remove `--idle-timeout` from a service unit, and set `agent.idle_timeout` instead.
5. Check what reads the old output:
   - the master password and two-factor prompts now name the profile
     (`Master password (default): `), in the terminal and in pinentry;
   - the first line of `tyr vault status` is now `profile: <name>`;
   - the `vault_status` document of `--json` has no `agent` field.
6. Once you add a second profile, change a screen-lock hook to `tyr vault lock --all`.

To go back to 0.3.x, first run `tyr auth logout --all` with the new version if you added profiles:
0.3.x knows the `default` account only and would leave the tokens of the others on disk. Then stop
the agent and start the old one.

### Known problems

- With a private CA (`--ca-file`), every request and every notification connection first makes a
  TLS handshake that `tyr` refuses. A Vaultwarden that serves TLS itself (`ROCKET_TLS`) logs a
  panic of one of its threads for each one (`unexpected polling after handshake`); it keeps
  answering. Behind a reverse proxy this is not expected, and was not tried (#230).
- A command run at once after `tyr-agent` starts can, rarely, end with exit 11 (no agent). It was
  seen once. Run it again; a script that starts the agent should wait until `tyr vault status`
  answers (#231).
- Notifications over TLS were tried only against a Vaultwarden that serves TLS itself with a
  private CA, not behind a reverse proxy or with a public certificate authority. If the channel
  cannot connect, `tyr vault status` shows `unavailable` and the periodic sync goes on.

### Changed

- `tyr vault status` prints the profile it speaks of: `profile: <name>` is its first line, and the
  `vault_status` document has a `profile` field.
- `tyr auth list` shows which account is failing: `sync failed (<kind>)`, `notifications down` or
  `sync stopped (session_expired)` at the end of its line, and `sync_failure`, `sync_stopped` and
  `notifications` in the `auth_list` document. A later successful sync clears the failure, while
  `tyr vault status` keeps showing the last failed background sync.
- **Breaking:** the master password and two-factor prompts name the profile, `default` included
  (`Master password (default): `, and the pinentry dialogues likewise). A script that matches the
  old text has to change.
- **Breaking:** the agent now signs in, syncs and keeps the session. `tyr auth login`, `tyr auth
  logout`, `tyr auth status`, `tyr vault sync`, `tyr vault unlock`, `tyr vault lock` and `tyr
  vault status` need a running `tyr-agent`: without one they end with exit 11. Before, `auth
  logout`, `auth status`, `vault sync` and `vault status` worked with no agent.
- **Breaking:** the protocol between `tyr` and `tyr-agent` is now version 2. Upgrade both
  together and restart the agent; a `tyr` and an agent of different versions end with exit 12.
- **Breaking:** the `vault_status` document has no `agent` field, and gains `background_sync` and
  `notifications`. `tyr vault status` with no agent is exit 11, and with an agent of another
  version exit 12, where it printed `unreachable` and `incompatible` with exit 0.
- `tyr item list`, `tyr item get`, `tyr item totp` and `tyr folder list` are run by the agent,
  which reads the cache and sends back what the command prints. They print what they did, but the
  agent is now checked first: with no agent they end with exit 11, also when you are not signed in,
  have never synced or the state is unsafe, where they ended with exit 3, 14 or 22.
- `tyr auth login` runs one KDF, or two when a second factor is wanted. The `--ca-file` is read by
  the agent.
- `tyr item create`, `edit`, `delete`, `restore`, `repair` and `tyr folder create`, `rename`,
  `delete` are run by the agent: it selects, encrypts, sends the request and updates the cache,
  and `tyr` opens no state file and makes no request to the server. The agent is checked first,
  also by a command that names its item or folder by ID, which worked with no agent: without one
  they end with exit 11. A locked vault is still enough for those.
- A write that `tyr` sent to the agent is completed by it also when `tyr` is killed; a `tyr` that
  loses the agent after sending it ends with exit 21 (`outcome_unknown`).
- **Breaking:** the agent takes the lock of the state directory when it starts and holds it: a
  second `tyr-agent` on the same directory refuses to start (exit 1). It reads the files once, so
  changes made to them under a running agent are not seen.
- `tyr auth logout` never waits. A sync or a change it interrupts ends as not logged in, or as
  `outcome_unknown` when the change was already on its way to the server. Only `tyr vault sync`
  and the write commands answer exit 18 (`state_busy`). Two `tyr vault sync` at once share one
  run.
- A `--server` or `--email` that is not acceptable is refused by the agent: with no agent `tyr auth
  login` ends with exit 11 where it ended with exit 2.
- **Breaking:** `tyr-agent --idle-timeout` is removed: the agent exits 2 on it. Set
  `agent.idle_timeout` in `config.toml` (`tyr config set agent.idle_timeout 5m`) and edit a
  service unit that passes the flag.
- The agent now reads `config.toml` once at start, its `agent` table only. An unsafe or invalid
  file stops it with exit 16; `tyr config set` of an `agent` key warns that a restart is needed.
- The message of exit 18 is now `the agent is busy with another sync or change of this vault. Run
  the command again.`

### Added

- Several accounts in one agent, as **profiles**. `--profile <NAME>` or `TYR_PROFILE` selects one,
  and `tyr auth login --profile <NAME>` creates it; with no selector it is `default`, which is the
  account you had, so no new login is needed. Each profile has its own session, cache, key, idle
  timer, background sync and notification channel. One agent holds at most 8.
- `tyr auth list`, `tyr auth logout --all` and `tyr vault lock --all`. A screen-lock hook should
  run `tyr vault lock --all`: plain `tyr vault lock` locks the selected profile only.
- `[profile.<name>.agent]` and `[profile.<name>.cli]` tables in `config.toml` override the file's
  own settings for one profile. A wrong one is `config_invalid` for `tyr` and stops the agent.
- **Profile names are public:** they appear in errors and in the agent's logs, so put nothing
  sensitive in one.
- The agent keeps the server's notification channel open whenever you are signed in, locked or
  not, and syncs soon after the vault changes elsewhere. `tyr vault status` shows the channel as
  `connecting`, `connected` or `unavailable`; the periodic sync goes on when it cannot be had.
  Settings: `agent.notifications.*`. The agent also keeps the access token in memory between
  syncs and refreshes it only when the server refuses it.
- Background sync: while you are logged in the agent syncs at start and then every hour (locked
  or not), with a doubling retry after a failure. `tyr vault status` reports whether it runs
  (`on`, `off`, `stopped`), the last success and the last failure. A rejected session stops it
  until the next login.
- The `agent` table: `agent.idle_timeout`, `agent.sync.enabled`, `agent.sync.interval` (`5m` to
  `24h`), `agent.sync.retry.min` and `.max` and `agent.notifications.*`, known to
  `tyr config set`, `get`, `list` and `unset`.
- `waiting for the server...` on stderr when a sign-in or a sync is unanswered after 5 seconds, on
  a terminal and without `--json` only.

### Fixed

- The `Run:` hint of a warning names the profile selected by `--profile` or `TYR_PROFILE`, as the
  hints of errors do: after a write whose cache update failed, `Run: tyr --profile work vault
  sync` syncs the profile that was changed.

## [0.3.1] - 2026-12-24

**Warning for v0.3.0 users:** items whose URIs were written by `tyr` 0.3.0 (`item create`, or `item
edit` that added a URI) show no URIs in official Bitwarden clients, and saving one there **deletes
its URIs from the server**. Do not save those items in an official client before they are repaired.
Upgrade to 0.3.1, then run:

```sh
tyr vault sync
tyr item repair --dry-run
tyr item repair
```

A URI that an official client has already deleted cannot be brought back by `tyr item repair`.

### Security status

`tyr` is pre-1.0 and has had no security audit. The threat model is
[docs/architecture/threat-model.md](docs/architecture/threat-model.md).

Protections not delivered yet (`TM-REL-3`):

- `TM-DISK-8`: OS keyring for the refresh token (best-effort, Linux and macOS). The refresh token
  stays in a state file only the user can read.
- `TM-SSH-1` to `TM-SSH-4`: SSH agent constraints (mandatory, Linux and macOS), due in `v0.5.0`.
  There is no SSH agent yet.

Protections absent or best-effort per platform (`TM-MEM-13`):

| Protection | Linux | macOS |
| :-- | :-- | :-- |
| `TM-MEM-9` `mlock` on key pages | best-effort: can fail under `RLIMIT_MEMLOCK` | best-effort: can fail under `RLIMIT_MEMLOCK` |
| `TM-MEM-10` `MADV_DONTDUMP` on key pages | best-effort: `madvise` can fail | absent: macOS has no `MADV_DONTDUMP` |

Other platforms are not supported: they do not build. The `info` line `tyr-agent` logs at start
states the outcome of `TM-MEM-9` and `TM-MEM-10` on the running system.

### Upgrading from 0.3.0

Replace both `tyr` and `tyr-agent`. The protocol between them and the cache are those of 0.3.0, so
no new sync or login is needed.

### Fixed

- `tyr item create` and `tyr item edit` send `uriChecksum` with every URI, so official clients keep
  them (#220). Every `item edit` also adds the checksum to stored URIs that have none; an edit that
  only sets the same password on such an item now sends it. A stored URI whose checksum is wrong or
  unreadable is left as it is, with a warning.

### Added

- `tyr item repair`: adds the missing URI checksums to every item, the trash included, or to the
  ones `<item>`, `--username`, `--folder` and `--uri` keep; `--dry-run` only reports (#220).

## [0.3.0] - 2026-12-22

### Security status

`tyr` is pre-1.0 and has had no security audit. The threat model is
[docs/architecture/threat-model.md](docs/architecture/threat-model.md).

Protections not delivered yet (`TM-REL-3`):

- `TM-DISK-8`: OS keyring for the refresh token (best-effort, Linux and macOS). The refresh token
  stays in a state file only the user can read.
- `TM-SSH-1` to `TM-SSH-4`: SSH agent constraints (mandatory, Linux and macOS), due in `v0.5.0`.
  There is no SSH agent yet.

Protections absent or best-effort per platform (`TM-MEM-13`):

| Protection | Linux | macOS |
| :-- | :-- | :-- |
| `TM-MEM-9` `mlock` on key pages | best-effort: can fail under `RLIMIT_MEMLOCK` | best-effort: can fail under `RLIMIT_MEMLOCK` |
| `TM-MEM-10` `MADV_DONTDUMP` on key pages | best-effort: `madvise` can fail | absent: macOS has no `MADV_DONTDUMP` |

Other platforms are not supported: they do not build. The `info` line `tyr-agent` logs at start
states the outcome of `TM-MEM-9` and `TM-MEM-10` on the running system.

### Upgrading from 0.2.0

Stop a running `tyr-agent` and start the new one, then run `tyr vault sync` once: the cache of
`v0.2.x` reads as not synced (exit 14) until then.

To go back to `v0.2.x`, which cannot read the new cache, run `tyr vault sync` with the older
binary, or `tyr auth logout` and log in again.

### Added

- Opt-in picker and fuzzy matching for `tyr item get` and `tyr item totp`. With `cli.picker = true`
  several matches open a menu on the terminal (arrows or `j`/`k`, Enter, Esc) instead of exit `9`.
  With `cli.fuzzy_match = true` as well, a name that matches nothing exactly offers the names that
  contain its characters in order; such a match is only used once chosen. Neither opens under
  `--json` or `--no-prompt`, and neither reaches a write command. `config get` and `config list`
  print the two new keys as booleans.
- `tyr` reads a cipher stored as one encrypted blob (AES-256-GCM, COSE and CBOR): it is listed,
  searched and read like any login (`item list`, `item get`, `item totp`, URL selection), and can
  be trashed, restored and purged. `item edit` refuses it with the new error code
  `read_only_format` (exit `19`); `tyr` never writes a blob. A blob `tyr` cannot read keeps the
  `vault sync` warning. The agent opens blobs under the new `blob` capability and never returns a
  TOTP secret. No official client writes a blob on an account `tyr` can unlock today: the SDK writes
  them for accounts of the newer key format (V2), which `tyr` does not unlock yet (#121).
- `tyr item delete <ITEM>` moves a login item to the trash, and with `--permanent` deletes it for
  good (by ID or exact name only, never a URL); `tyr item restore <ID>` moves it back. By ID
  neither needs the agent or an unlocked vault. Organization items, items that are not logins and
  items `tyr` cannot read are refused with exit `19`, as is trashing an item already in the trash
  or restoring one that is not.
- `tyr item edit <item>` changes a login item: name, username, password, URIs (add or clear),
  folder, notes and TOTP secret, by flags or by one `--stdin-json` document. Secrets come from a
  prompt, stdin or `--generate`, never from argv. A changed password moves the old one into the
  item's history; a password equal to the stored one sends nothing. What `tyr` does not edit goes
  back as the server sent it, and an edit of a revision the server has moved on from fails. The
  agent compares the two passwords under the new `encrypt-compare` capability.
- `tyr password generate` prints a random password (`--length`, default 20, at most 128, with
  `--no-lowercase`, `--no-uppercase`, `--no-digits` and `--no-symbols`) or, with `--passphrase`, a
  passphrase of EFF large list words (`--words`, `--separator`, `--capitalize`,
  `--include-digit`). It needs no account, no agent and no configuration file, follows the
  newline rule of `item get --field`, and under `--json` prints `{"password": ...}`.
- The agent serves `encrypt`: it encrypts a batch of values to type 2 cipherstrings with a fresh IV
  each, makes a new item key when asked and returns it only wrapped under the user key, and
  checks a value marked as a TOTP secret first. It announces the `encrypt` capability in `hello`;
  the protocol version stays `1`.
- `tyr item list --trash` lists the trashed personal login items (same columns and `--json`
  document as `item list`; `--folder`, `--name` and `--uri` combine with it). No other read
  command ever selects a trashed item.
- `tyr vault sync` warns, with the count only, when the server stores items in a format `tyr`
  cannot read yet (an encrypted blob it cannot open); they are kept and left out of every read
  command.
- `tyr vault sync`, `tyr auth login`, `tyr auth logout`, every write to the vault and every unlock
  (`tyr vault unlock`, and the unlock a read or write command does on a locked vault) take one
  exclusive state lock (the `lock` file of the state directory), so that two of them cannot undo
  each other: a logout cannot be undone by a sync or an unlock that was waiting, and a second login
  cannot overwrite the first. A command waits at most 45 seconds in silence, then fails with the new
  code `state_busy`, exit `18`, having changed nothing, and can be run again unchanged. An unlock
  whose prompt spanned a logout and a login to another account is `not_logged_in` and gives the
  agent nothing. Readers and `tyr vault lock` never take the lock.
- `tyr folder create <NAME>` creates a folder (the first command that writes to the server). The
  agent encrypts the name, one request goes to the server, and the new folder is in `tyr folder
  list` at once, with every other cached entry unchanged. A name a cached folder already has
  (equal after lower-casing; undecryptable names are not compared) is `folder_exists`, exit `19`,
  and nothing is sent. The server rejecting the change is `write_rejected`, exit `20`, after one
  ordinary sync; a request that may have been applied but got no usable answer is
  `outcome_unknown`, exit `21`, and is never repeated or synced. A write the server accepted
  whose cache update failed exits `0` with one warning. `--json` prints `{"id": "<uuid>"}`.
- `tyr folder rename <FOLDER> <NEW-NAME>` and `tyr folder delete <FOLDER>`. `<FOLDER>` is an ID or
  an exact name (equal after lower-casing; no trimming, no substring): a cached folder with that ID
  is the match, and only if none has is it tried as a name; none is exit `8`, several are exit `9`
  with the folder IDs. A rename also refuses its own current name (`folder_exists`, exit `19`). A
  delete removes the folder whatever it holds: its items stay, without a folder, and the cache
  comes from an ordinary sync run inside the command. A delete by the ID of a cached folder needs
  no agent and no key and works with a locked vault. Both print `{"id": "<uuid>"}` under `--json`
  and follow the failure codes of `folder create`.
- `tyr item create` creates a personal login item: `--name` (required), `--username`, `--uri`
  (repeatable), `--folder` (an ID or an exact name; none is exit `8`, several exit `9`), and the
  secrets, none of which ever takes a value in argv or the environment: the password by `--password`
  (a prompt, once, no repeat), `--password-stdin` or `--generate` (the defaults of `password
  generate`, never printed); the TOTP secret by `--totp` or `--totp-stdin`; the notes by `--notes`
  (one line) or `--notes-stdin` (several lines, at most 7439 bytes). Stdin lines come in the order
  password, TOTP secret, notes, the notes being the rest of the input. `--stdin-json` reads the
  whole item from one JSON document (`cli-input.schema.json`), with a match rule per URI. The agent
  makes the item key and encrypts every field under it; the new item is in `item list` and `item
  get` at once. A TOTP secret the agent cannot read is `totp_unsupported`, exit `15`, with nothing
  sent; a prompt flag with `--no-prompt` or no terminal is `prompt_required`, exit `10`; a cancel
  is exit `130`; an empty value is a usage error. The secrets are asked with no state lock held, so
  a `vault sync` run meanwhile is not delayed, and a prompt that spans a logout and a login to
  another account sends nothing. Duplicate names are allowed; `--json` prints `{"id": "<uuid>"}`.
  A create is never repeated: no usable answer is `outcome_unknown`, exit `21`.

### Changed

- An unsafe or unreadable local state (for example a `vault.json` of an unknown version) has its
  own error codes, `state_unsafe` and `state_unreadable`, with exit status `22`, instead of
  `internal` with exit `1`. The messages are unchanged. Scripts that match exit `1` or `internal`
  for these failures must be updated.
- The cache (`vault.json`) is now version 3: it keeps every cipher object of the server's `/sync`
  answer exactly as the server sent it (every type, organization items and trashed items
  included), plus the user id, instead of the parsed login items. What the read commands show
  does not change. **After upgrading, run `tyr vault sync` once**: a version 1 or 2 cache is read
  as "not synced" (exit 14) until the next sync replaces it.
- Downgrading: `v0.2.x` cannot read a version 3 cache (`state_unreadable`, exit 1). Run `tyr vault
  sync` with the older binary, which ignores the cache and writes a version 2 one, or `tyr auth
  logout` and log in again.

### Fixed

- Sign-in works against Vaultwarden 1.38.0: the password grant now sends
  `Bitwarden-Client-Version: 2026.10.1`, the version floor of that server (and of bitwarden.com),
  which Vaultwarden 1.37.5 ignores. No other request carries a client header, and `tyr` sends no
  client name.
- A server that refuses `tyr`'s client version at sign-in (Vaultwarden 1.38.0 and its version
  floor) is no longer reported as a wrong password: `tyr auth login` fails with the new code
  `client_version_refused`, exit `1`, and says to update `tyr`.

## [0.2.0] - 2026-12-19

### Security status

`tyr` is pre-1.0 and has had no security audit. The threat model is
[docs/architecture/threat-model.md](docs/architecture/threat-model.md).

Protections not delivered yet (`TM-REL-3`):

- `TM-DISK-8`: OS keyring for the refresh token (best-effort, Linux and macOS). The refresh token
  stays in a state file only the user can read.
- `TM-SSH-1` to `TM-SSH-4`: SSH agent constraints (mandatory, Linux and macOS), due in `v0.5.0`.
  There is no SSH agent yet.

Protections absent or best-effort per platform (`TM-MEM-13`):

| Protection | Linux | macOS |
| :-- | :-- | :-- |
| `TM-MEM-9` `mlock` on key pages | best-effort: can fail under `RLIMIT_MEMLOCK` | best-effort: can fail under `RLIMIT_MEMLOCK` |
| `TM-MEM-10` `MADV_DONTDUMP` on key pages | best-effort: `madvise` can fail | absent: macOS has no `MADV_DONTDUMP` |

Other platforms are not supported: they do not build. The `info` line `tyr-agent` logs at start
states the outcome of `TM-MEM-9` and `TM-MEM-10` on the running system.

### Upgrading from 0.1.0

Run `tyr vault sync` once after upgrading: the cache now keeps each URI's rule, and the cache of
`v0.1.0` reads as not synced (exit 14).

### Added

- Colour in human output and in `--help`, errors and warnings. It is used on a stream only when
  that stream is a terminal, `NO_COLOR` is unset or empty and `--json` is not given; stdout and
  stderr are decided separately. Only fixed words (labels, IDs, states, the `tyr:` prefix) are
  painted, never a value from the vault, so no information is carried by colour alone and the
  JSON is unchanged. `tyr-cli` now builds clap with its `color` feature.
- A URL as the item argument, and `--uri`. `tyr item get` and `tyr item totp` take a URL as
  `<item>` (a value with `://`; a bare host is still a name), and `item get`, `item totp` and
  `item list` take `--uri <URL>` to keep the items with a URI that matches it, by Bitwarden's
  match rules (base domain, host, starts with, exact, regular expression, never; see
  `docs/architecture/bitwarden-contracts.md` section 19). The agent does the matching, so no URI
  reaches the `tyr` process; an agent started before this version is exit 12 when a URL is used.
  `cli.default_uri_match` sets the rule of a URI that has none (default: base domain). Equivalent
  domains are not applied. **After upgrading, run `tyr vault sync` once:** the cache now keeps each
  URI's rule, and the cache of `v0.1.0` reads as not synced (exit 14).
- Pinentry. With `pinentry.program` set in the configuration file (an absolute path; no `PATH`
  search), the master password and the two-factor code are asked through that program, with or
  without a terminal, so GUI launchers and editor plugins can unlock. `pinentry.args` adds fixed
  arguments; `tyr config set` takes several values for an array key. The program is checked
  (owner, permissions, its directory) before every start, never receives a secret in its
  arguments or environment, and does not fall back to the terminal: a program that cannot be used
  is the new exit code 17 (`pinentry_unsafe`, `pinentry_failed`). `--password-stdin` and
  `--no-prompt` still win. See `docs/architecture/pinentry-protocol.md`.
- A wrong master password at `tyr vault unlock` (and the unlock of a read command) is asked
  again, three attempts in total, through pinentry and at a terminal whose stdin is a terminal.
  `auth login` and `--password-stdin` still make one attempt.
- `tyr config list`, `get`, `set`, `unset` and `path`, and a user-edited configuration file,
  `$XDG_CONFIG_HOME/tyr/config.toml` (else `~/.config/tyr/config.toml`). The first key is
  `cli.log_level` (`error`, `warn`, `info`, `debug`, `trace`; `TYR_LOG` overrides it). A file with
  unsafe ownership or permissions, or an invalid one, stops every command except `tyr vault lock`
  and `tyr config path` with the new exit code 16 (`config_unsafe`, `config_invalid`). Unknown keys
  warn and are ignored. New `--json` documents: `config_list`, `config_get`, `config_set`,
  `config_unset`, `config_path`.

## [0.1.0] - 2026-12-16

### Security status

`tyr` is pre-1.0 and has had no security audit. The threat model is
[docs/architecture/threat-model.md](docs/architecture/threat-model.md).

Protections not delivered yet (`TM-REL-3`):

- `TM-DISK-8`: OS keyring for the refresh token (best-effort, Linux and macOS). The refresh token
  stays in a state file only the user can read.
- `TM-SSH-1` to `TM-SSH-4`: SSH agent constraints (mandatory, Linux and macOS), due in `v0.5.0`.
  There is no SSH agent yet.

Protections absent or best-effort per platform (`TM-MEM-13`):

| Protection | Linux | macOS |
| :-- | :-- | :-- |
| `TM-MEM-9` `mlock` on key pages | best-effort: can fail under `RLIMIT_MEMLOCK` | best-effort: can fail under `RLIMIT_MEMLOCK` |
| `TM-MEM-10` `MADV_DONTDUMP` on key pages | best-effort: `madvise` can fail | absent: macOS has no `MADV_DONTDUMP` |

Other platforms are not supported: they do not build. The `info` line `tyr-agent` logs at start
states the outcome of `TM-MEM-9` and `TM-MEM-10` on the running system.

### Added

- Prebuilt release archives of `tyr` and `tyr-agent` (Linux x86_64 and aarch64, static; macOS on
  Apple Silicon), each with a SHA-256 checksum file and a build provenance attestation.
- `tyr-agent` serves `totp`: it computes an item's one-time code from the encrypted secret, so
  the seed never leaves the agent.
- `tyr-agent`, which answers `hello` and `status` on its UNIX socket, and `tyr vault status`,
  which reports whether the agent is reachable and locked.
- The global flags `--json` and `--no-prompt`, the exit codes 0 to 15 and one-line `tyr:` error
  messages; with `--json`, errors are one JSON document on the last line of stderr and log lines
  are JSON too.
- `tyr-agent` serves `unlock`, `lock`, `password-hash` and `decrypt`, keeps the user key in
  memory only, and locks itself after the idle timeout (`--idle-timeout`, default 15 minutes).
- `tyr auth status` and `tyr auth logout`. The account and the session are kept in
  `$XDG_STATE_HOME/tyr` (default `~/.local/state/tyr`), in files only the user can read.
- `tyr auth login` for Vaultwarden: email, master password and a TOTP second factor, with
  `--server`, `--email`, `--ca-file` (a private CA) and `--password-stdin`. It ends logged in,
  unlocked and synced.
- The error codes `rate_limited` (exit 7) and `cancelled` (exit 130, Ctrl-C at a prompt).
- `tyr item get` (with `--field`, `--username`, `--folder`) and `tyr item totp`, which select one
  item by ID or name; a single value is printed without a trailing newline when stdout is not a
  terminal (`--newline` and `--no-newline` force it); the error code `totp_unsupported` (exit 15).
- `tyr item list` (with `--folder` and `--name`) and `tyr folder list`, which decrypt names
  through the agent and ask for the master password on the terminal when the vault is locked; the
  error code `not_synced` (exit 14) when the vault was never synced.
- `tyr vault sync` fetches the vault from the server into a local cache that holds only encrypted
  fields; `tyr auth logout` deletes the cache.
- `tyr-agent` and `tyr` disable core dumps and refuse to start if they cannot; `tyr-agent` also
  denies debugger attach and keeps the page holding the vault key out of swap and dumps where the
  system allows.
- `tyr vault unlock` (with `--password-stdin`) and `tyr vault lock`; `tyr vault status` now
  reports the time of the last sync.

### Changed

- Usage errors no longer repeat what was typed, and an unexpected failure exits 1 instead of 101.

[Unreleased]: https://github.com/jaoppb/tyr/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/jaoppb/tyr/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/jaoppb/tyr/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/jaoppb/tyr/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/jaoppb/tyr/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jaoppb/tyr/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jaoppb/tyr/releases/tag/v0.1.0
