# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Prebuilt release archives of `tyr` and `tyr-agent` (Linux x86_64 and aarch64, static; macOS on
  Apple Silicon), each with a SHA-256 checksum file and a build provenance attestation.
- `tyr-agent` serves `totp`: it computes an item's one-time code from the encrypted secret, so
  the seed never leaves the agent.
- `tyr-agent`, which answers `hello` and `status` on its UNIX socket, and `tyr vault status`,
  which reports whether the agent is reachable and locked.
- The global flags `--json` and `--no-prompt`, the exit codes 0 to 13 and one-line `tyr:` error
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
