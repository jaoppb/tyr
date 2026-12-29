# tyr

Unofficial Bitwarden CLI and secret agent written in Rust, designed with Domain-Driven Design
(DDD) and a feature-first architecture.

Successor to [jaoppb/rbw](https://github.com/jaoppb/rbw).

## Status

`tyr` is pre-1.0 and has had no security audit. Do not rely on it for anything you cannot
afford to lose. What is protected and what is not yet is in the **Security status** section of
each release and in [the threat model](docs/architecture/threat-model.md).

Version 0.5.0 works against [Vaultwarden](https://github.com/dani-garcia/vaultwarden) only. It
logs in with email, master password and a TOTP second factor, syncs the vault, and reads login
items (list, get, the item's TOTP code) and folders, selecting an item by ID, name or URL
(`--uri`). It creates, edits, trashes, restores and purges login items, creates, renames and
deletes folders, and generates passwords and passphrases. It can ask for the master password
through pinentry, reads a user-edited configuration file (`tyr config`) and colours human output.
Its agent signs in and syncs on its own, on a timer and when the server notifies a change, and one
agent holds several accounts as [profiles](#several-accounts).

Writes are specified and tested on Vaultwarden 1.38.0 only, and reach personal login items and
folders: organization items, other item types and attachments are never changed.

bitwarden.com is not supported yet: it refuses the version `tyr` reports and its new accounts
use an encryption `tyr` cannot read. See section 20 of
[the Bitwarden contracts](docs/architecture/bitwarden-contracts.md) for what was measured.

## Supported platforms

- Linux on x86_64 and aarch64 (static binaries).
- macOS on Apple Silicon.

Intel macOS and Windows are not supported.

## Install

Download the archive of your platform from the
[releases page](https://github.com/jaoppb/tyr/releases), then verify it:

```sh
sha256sum -c tyr-<tag>-<target>.tar.gz.sha256
gh attestation verify tyr-<tag>-<target>.tar.gz --repo jaoppb/tyr \
  --signer-workflow jaoppb/tyr/.github/workflows/release.yml
tar -xzf tyr-<tag>-<target>.tar.gz
```

On macOS use `shasum -a 256 -c` instead of `sha256sum -c`. Put `tyr`, `tyr-agent` and
`tyr-agent-worker` in one directory on your `PATH`; the agent does not start without the worker
beside it. See [docs/release.md](docs/release.md) for how releases are built.

The archive's `share/` holds completion scripts for bash, zsh and fish and the man pages; see
[how to install them](docs/release.md#completions-and-man-pages). `tyr completion generate` and
`tyr man generate` write them too.

## First use

Start the agent with `tyr agent start`, or install its service units (below); no account command
starts a `tyr-agent` itself. The agent holds the key
in memory only and locks itself after 15 minutes without use (`agent.idle_timeout` changes that).
Each account has a process of its own, `tyr-agent-worker`, which `tyr-agent` starts and watches.
It also signs in, syncs and keeps the session: every command that touches an account (`tyr auth`,
`vault`, `item` and `folder`) needs it running, and ends with exit 11 without it.

```sh
tyr agent start        # or once: tyr agent install, to start it at login
tyr auth login --server https://vault.example.com --email you@example.com
tyr item list
tyr item get <item>
tyr item totp <item>
tyr vault lock
```

`tyr auth login` asks for the master password and the second-factor code, and ends logged in,
unlocked and synced. After a lock, read commands ask for the master password again. Run
`tyr --help` and see [the CLI design](docs/architecture/cli-surface.md) for every command.

`tyr agent stop` ends it and `tyr agent status` says how it is. `tyr agent install` writes a
systemd user socket and service (Linux) or a launchd agent (macOS), with socket activation.

Upgrade `tyr`, `tyr-agent` and `tyr-agent-worker` together and restart the agent (on macOS from
0.4.x, stop the old agent first: the socket moved): a `tyr` and an
agent of different versions of the protocol end with exit 12. An upgrade from 0.3.x needs no new
login and no new sync. From 0.4.x the files of the `default` account move to `profiles/default/` in
the state directory when the new agent starts; going back is manual. See [the
changelog](CHANGELOG.md) for what else changes and for the way back.

To ask for the master password in a dialog instead of the terminal (so a launcher or an editor
plugin can unlock), name a pinentry program by its absolute path:

```sh
tyr config set pinentry.program /usr/bin/pinentry-gnome3
```

`PATH` is not searched, and the program must be owned by you or root and not be writable by
others. See [the pinentry protocol](docs/architecture/pinentry-protocol.md).

## Background sync and the `agent` table

While you are logged in, the agent syncs when it starts and then every hour, also while the vault
is locked: locked means no key, not no network. A failed sync keeps the previous cache and is
tried again after 1 minute, doubling up to 1 hour. The agent also keeps the server's notification
channel open and syncs soon after the vault changes elsewhere; the timer goes on when the channel
cannot be had.

`tyr vault status` shows the last success and failure of a profile and the state of its channel,
and `tyr auth list` which profile is failing now; no other command mentions them, so reads keep
serving the last cache. A rejected session stops the background sync until the next
`tyr auth login`.

The agent reads the `agent` table of `config.toml` once, when it starts, so restart it after a
change. An unsafe or invalid file stops it with exit 16.

```sh
tyr config set agent.sync.interval 30m   # 5m to 24h
tyr config set agent.sync.enabled false  # no periodic sync
tyr config set agent.notifications.enabled false  # no notification channel
tyr config set agent.idle_timeout 5m
```

The keys, their bounds and defaults are in
[the CLI design](docs/architecture/cli-surface.md#132-keys).

Known limits: the channel over TLS was tried only against a Vaultwarden that serves TLS itself with
a private CA, not behind a reverse proxy or with a public certificate authority. An agent that is
slow to answer is reported as not running. `tyr agent install` and the service units were never
tried in a real login session, after a reboot, on a real Nix install or on a Mac other than the CI
runner. See **Known problems** in [the changelog](CHANGELOG.md).

## Several accounts

```sh
tyr auth login --profile work --server https://vault.example.com --email you@example.com
tyr --profile work item list      # or TYR_PROFILE=work
tyr auth list
tyr vault lock --all              # what a screen-lock hook should run
tyr auth logout --all
```

With no selector a command acts on the profile `default`, so plain `tyr vault lock` locks that one
only. One agent holds at most 8 profiles, and the master password prompt names the one it asks
for. Profile names are public: they appear in errors and logs, so put nothing sensitive in one.

## Changing the vault

A write needs the server: there is no offline or queued write.

```sh
tyr item create --name <name> --username <user> --uri https://example.com --generate
tyr item edit <item> --set-username <user> --password   # asks for the new password
tyr item delete <item>                                 # to the trash
tyr item list --trash
tyr item restore <id>
tyr item delete <id> --permanent                       # for good, no confirmation
tyr item repair --dry-run                              # items tyr 0.3.0 wrote wrong, then:
tyr item repair                                        # add the missing URI checksums

tyr folder create <name>
tyr folder rename <folder> <new-name>
tyr folder delete <folder>                             # its items stay, without a folder
```

Passwords, TOTP secrets and notes are never arguments: they come from a prompt
(`--password`, `--totp`, `--notes`), from stdin (`--password-stdin`, `--totp-stdin`,
`--notes-stdin`, or a whole `--stdin-json` document), or from `--generate`.

The generator needs no account and no agent:

```sh
tyr password generate --length 32
tyr password generate --passphrase --words 6
```

## Picking among matches

`item get` and `item totp` select by ID, URL or exact name. To get a menu when several items
match, and optionally fuzzy name matching, turn them on:

```sh
tyr config set cli.picker true
tyr config set cli.fuzzy_match true
```

A fuzzy match is only used once you choose it. See
[the CLI surface](docs/architecture/cli-surface.md#61-picker-and-fuzzy-matching).

## Contributing

Contributor and agent guidelines live in [AGENTS.md](AGENTS.md).

## References

`bitwarden/clients` (GPL), `vaultwarden` (AGPL), `bitwarden/sdk-internal` and `bitwarden/server`
(AGPL) are protocol references only. No code is copied from them.

## Third-party material

The passphrases of `tyr password generate --passphrase` draw from the
[EFF large word list](https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt) (7776 words),
embedded unmodified in the binary. It is © Electronic Frontier Foundation, licensed under
[Creative Commons Attribution 3.0 United States](https://creativecommons.org/licenses/by/3.0/us/).
Its provenance and hash are in
[the generator's data directory](crates/kernel/generator/data/PROVENANCE.md).

## License

[MIT](LICENSE)
