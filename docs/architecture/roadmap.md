# Roadmap

## 1. Purpose, scope, and status

This document orders the work on `tyr` into milestones. A milestone is a promise about what a
user can do when it ships, not a date: the roadmap is ordered, not scheduled, and no milestone has
a time box. It contains no code, and nothing is copied from `bitwarden/clients`, `vaultwarden`, or
`bitwarden/sdk-internal`.

Status: current through `v0.5.0` (section 7), with `v0.6.0` amended for the graphical client
(#285, section 8). The milestones are
declared in `tools.toml` (`[github.milestones]`) and applied with `tools repo sync`. Each later
milestone is refined when it starts; until then its epic holds only scope and non-goals.

## 2. Milestones at a glance

| Milestone | Theme | Epic | Exit condition |
| :-- | :-- | :-- | :-- |
| `v0.1.0` | Log in, unlock, sync, and read logins on Vaultwarden | #4 | Acceptance scenario green for PBKDF2 and Argon2id; release tagged with binaries, checksums, and attestations |
| `v0.2.0` | Pinentry, URL matching, config and colour on Vaultwarden | #42 | Ships #46, #47, #48, #75 and #103; bitwarden.com support moved to `Backlog` (section 4) |
| `v0.3.0` | Write and edit vault items | #43 | Login items and folders can be created, edited, and deleted |
| `v0.4.0` | Background sync and notifications | #44 | The agent owns the state, sync, reads and writes, re-syncs on a timer and on server notifications, and holds several accounts as profiles |
| `v0.5.0` | One process per account, and easier daily use | #236 | Each account runs in its own process behind one start, one socket and the same commands |
| `v0.6.0` | SSH agent and graphical client | #45, #285 | SSH keys in the vault are served on a separate socket; `tyr-gui` shows a vault through the agent |
| `v0.7.0` | More vault content | #246 | Other item types, custom fields and attachments can be read, written and deleted |
| `Backlog` | Unscheduled | none | Not applicable |

Each epic is a sub-issue of #1 and depends on the previous milestone's epic (`v0.2.0` on #4).
`v0.6.0` is the one milestone with two epics: #45 and #285, each a sub-issue of #1.

## 3. `v0.1.0`

Scope (decided in #1 and #4): Vaultwarden only; login with email, master password, and TOTP on
PBKDF2 and Argon2id accounts; a minimal `tyr-agent` holding the key in memory behind a UNIX socket
with an idle timeout; sync and read of login items and folders; a tagged release with Linux and
macOS binaries.

Non-goals: bitwarden.com and self-hosted official servers, second factors other than TOTP, SSO,
API-key login, organizations, other item types, attachments, sends, any write, background sync,
SSH, crates.io and distro packages, and any `rbw` compatibility.

### Issues

The walking skeleton (#23) and the Rust gates (#12) come first, so no feature code merges before
the gates exist. Crate names are those of `crate-layout.md` section 3.

| Issue | Title | Creates | Blocked by |
| :-- | :-- | :-- | :-- |
| #30 | CLI foundation: global flags, error output, exit codes | none | #23, #12 |
| #31 | Cipherstring and crypto kernel with the known-answer vectors | `tyr-cipherstring`, `tyr-crypto` | #23, #12 |
| #32 | Unlock, lock, password-hash, decrypt in the agent with the idle timeout | none | #31 |
| #33 | Harden the agent and CLI processes | none | #32 |
| #34 | `auth login`, `auth logout`, `auth status` | `tyr-identity-domain`, `tyr-identity`, `tyr-api`, `tyr-store`, `tyr-prompt` | #30, #32 |
| #35 | `vault sync` and the encrypted cache | `tyr-vault-domain`, `tyr-vault` | #34 |
| #36 | `vault unlock`, `vault lock`, `vault status` | none | #35 |
| #37 | `item list` and `folder list` | none | #35 |
| #38 | `item get` and `item totp` | `tyr-otp` | #37 |
| #39 | Seed the Vaultwarden fixture and run the acceptance scenario in CI | none | #36, #38 |
| #40 | Release workflow and tag ruleset | none | #12, #13 |
| #41 | Release `v0.1.0` | none | #33, #39, #40 |

### Dependency graph

```text
#23, #12 -> #30 CLI foundation
#23, #12 -> #31 kernel -> #32 agent operations -> #33 hardening
#30, #32 -> #34 auth -> #35 sync -> #36 vault commands
                        #35 -> #37 lists -> #38 get and totp
#36, #38 -> #39 acceptance
#12, #13 -> #40 release workflow
#33, #39, #40 -> #41 release v0.1.0
```

The live contract test of #20 is a follow-up under #4, blocked by #31, #34, and #35. It is not on
the path to the release.

### `--json` contract tests

Each document of `cli-output.schema.json` is validated by exactly one issue. The harness is built
by #30 and reused.

| Issue | `$defs` documents |
| :-- | :-- |
| #30 | `error` |
| #34 | `auth_logout`, `auth_status` |
| #35 | `vault_sync` |
| #84 | `auth_login` |
| #36 | `vault_unlock`, `vault_lock`, `vault_status` |
| #37 | `item_list`, `folder_list` |
| #38 | `item_get`, `item_totp` |

`auth login` is delivered by #34 without the first sync; #84 wires the first sync in and owns the
`auth_login` document.

### Exit condition

The scripted scenario of `cli-surface.md` section 10 is green in CI for a PBKDF2 account and an
Argon2id account (#39), and `v0.1.0` is tagged with binaries, a checksum file, and attestations
(#41). The release notes carry the `not yet` rows of the protection table (`TM-REL-3`).

## 4. `v0.2.0`: pinentry, URL matching, config and colour

Epic: #42 (bitwarden.com support, moved out; see below). Re-planned on 2026-12-19: decision D7
fired, so `v0.2.0` ships what merged and the epic moved to `Backlog`.

Shipped: #46 (pinentry), #47 (a URL as the item argument and `--uri`), #48 (the `config` noun),
colour (#75), the upstream reference pins and `BW` (#103) and the bitwarden.com contracts (#110,
section 20 of `bitwarden-contracts.md`, as documentation only). Still Vaultwarden only and
read-only. `TM-ACTOR-8` is answered by #46 and `TM-DISK-10` by #48.

Moved to `Backlog` (#42, #111 to #116, #121):

- bitwarden.com sign-in and sync in the US and EU regions, with client identification, the
  new-device verification and the remember-device token. D7 fired in #110: bitwarden.com refuses
  the version `tyr` reports (`Bitwarden-Client-Version` floor, contracts section 20.2), rate-limits
  the client name `tyr` in the US region, and new accounts use the V2 account encryption
  (section 20.11, #121), which `tyr` cannot read.
- Captcha is not issued (D5, observed in #110), so it needs no handling.
- Planning it again needs an answer to the version floor (a documented exception to contracts
  section 4, or not) and #121 first.

Non-goals of the milestone as shipped: bitwarden.com, email and hardware second factors, SSO,
API-key login, self-hosted official servers, any write, and organizations.

## 5. `v0.3.0`: write and edit

Epic: #43, refined on 2026-12-19 (decisions D1 to D16 are in its body). Everything in its scope
shipped and nothing moved out: `item create`, `item edit`, `item delete` (to the trash, or
`--permanent`) and `item restore` for login items, with `item list --trash` (the trash is listed,
never selected by a name); folder create, rename, and delete; a generator of passwords and
passphrases (`tyr password generate`, also `--generate` of a new item password); encryption behind
the agent, with the password comparison (`encrypt-compare`); the version 3 cache, which keeps every
cipher as the server sent it; one state lock; the opt-in picker and fuzzy matching of `item get` and
`item totp` (#49). The design of the write commands is `cli-surface.md` sections 3.18 to 3.26
(#132). A guided dialogue (a wizard) for `item create` and `item edit` is the follow-up #157, in
`Backlog`. Writes are specified and tested on the pinned Vaultwarden only.

Also shipped, beyond the epic's first scope:

- The pin moved to Vaultwarden `1.38.0` (#149), after sign-in with the client version header
  (#146) and the test seeder (#147, #161) worked on it.
- Reading a cipher stored as one encrypted blob (#148, #152), with its acceptance pass (#177).
  `tyr` never writes one.
- Its own error codes for a refused client version (#163) and for unsafe or unreadable local state
  (#160).
- Maintenance: the upstream drift and live contract alarms (#143, #144) and `tools` `v0.7.0` (#169).

Non-goals: other item types, organization items, custom fields (preserved, never edited),
attachments, sends, import and export, bulk operations, offline or queued writes, bitwarden.com
and the V2 account encryption (#121), and moving sync or writes into the agent (`v0.4.0`).

First step: the pin bump (#129), then the write-path contracts (#130) beside the design that does
not depend on the server (#131), then the design of the write commands (#132). Recorded
constraints: the write-path rules of `bitwarden-contracts.md` section 14, and the output contract
of `cli-surface.md` section 7, which grows only by amending the schema first.

### Issues

| Issue | Kind | Title | Blocked by |
| :-- | :-- | :-- | :-- |
| #129 | task | Bump the pins, re-verify the contracts | none |
| #130 | spike | Write-path contracts and encryption vectors | #129 |
| #131 | task | Design `encrypt`, the version 3 cache and the generator | #129 |
| #132 | task | Design the write commands, their errors and the cache rules | #130, #131 |
| #133 | story | Encrypt in the agent | #130, #131 |
| #134 | story | Keep every cipher as sent; `item list --trash` | #131 |
| #135 | story | Generate passwords and passphrases | #131 |
| #136 | story | Create, rename and delete folders (write path skeleton, the state lock) | #132, #133, #134 |
| #137 | story | Create login items | #136, #135 |
| #138 | story | Edit login items | #137 |
| #139 | story | Delete and restore login items | #136 |
| #49 | story | Opt-in interactive picker and fuzzy matching | #48 (shipped), #138, #139 |
| #140 | task | Write acceptance scenario | #138, #139 |
| #141 | task | Close out the milestone | #140, #49, #152, #177 |
| #143 | task | Upstream references drifted | none |
| #144 | task | Live contract failure on the newest Vaultwarden | none |
| #146 | fix | Send `Bitwarden-Client-Version` on the password grant | #129 |
| #147 | task | Register the seeder's accounts on Vaultwarden `1.38.0` | #129 |
| #148 | spike | Read a cipher stored as one encrypted blob | #129 |
| #149 | task | Move the Vaultwarden pin to `1.38.0` | #146, #147, #148 |
| #152 | story | Read a blob cipher | #131, #148 |
| #160 | fix | `state_unreadable` for an unknown `vault.json` version | #134 |
| #161 | task | Stop sending `encryptedFor` from the seeder | #149 |
| #163 | fix | Report a refused client version at sign-in | #146 |
| #169 | task | Bump `tools` to `v0.7.0` | none |
| #177 | task | Blob-cipher pass of the acceptance scenario | #140, #152 |

### Dependency graph

```text
#129 pin bump -> #130 wire contracts -> #132 write-command design
#129          -> #131 foundations design -> #132
#130, #131 -> #133 encrypt in the agent
#131 -> #134 version 3 cache
#131 -> #135 generator
#132, #133, #134 -> #136 folder writes -> #139 item delete and restore
#136, #135 -> #137 item create -> #138 item edit
#138, #139 -> #49 picker
#138, #139 -> #140 acceptance
#140, #49, #152, #177 -> #141 close-out
#129 -> #146, #147, #148
#146, #147, #148 -> #149 pin 1.38.0
#131, #148 -> #152 blob read
#140, #152 -> #177 blob acceptance
#134 -> #160
#149 -> #161
#146 -> #163
```

If #130 finds that the pinned server cannot be made to refuse a stale write, #132, #133 and #136
to #141 are not started and the epic is re-planned; #131, #134 and #135 proceed.

The picker and fuzzy matching of #49 reach `item get` and `item totp` only: a write command
selects by the exact rules of `cli-surface.md` section 6. #49 waits for #138 and #139 as well as
for the `config` noun of #48 (shipped in `v0.2.0`): it is not blocked by #48 only.

The story #138 also carries the agent side of the password comparison (`same_as`, `same`, the capability
`encrypt-compare`, `ipc-contract.md` section 6.24) that #132 designs.

## 6. `v0.4.0`: background sync and server notifications

Epic: #44, refined on 2026-12-22 (decisions D1 to D13 are in its body). Scope: the committed shift
of `ipc-contract.md` section 2, taken to its end; a periodic sync; the server's notification
channel; and, scheduled in on 2026-12-23, several accounts in one agent (#66).

Everything in that scope shipped. The stop rule of the notification channel (D11) did not fire. One
thing moved out: splitting the one agent into one process per account, decided on 2026-12-25
([agent-per-account.md](agent-per-account.md), #233), is `v0.5.0` work, and #66 moved to its epic
(#236). The known problems #230 and #231 are planned there too.

What shipped:

- Profiles (#208): `--profile`, `TYR_PROFILE`, `auth list`, `--all` on `lock` and `auth logout`,
  the `[profile.<name>.*]` tables, and prompts that name the profile (#232 names it in the hints of
  warnings, #243 in `vault status`, and shows in `auth list` what is failing). One agent holds up
  to 8.

What the move means:

- The agent is the only process that reads or writes the state directory and the only one that
  talks to the server. It runs the Identity and Vault use cases: sign-in, sync, the read commands
  and the write commands (this replaces #43 D4, which left writes in the CLI). The CLI is flags,
  prompts and rendering, and sends use-case requests.
- The protocol version becomes `2` and the key-service requests (`decrypt`, `encrypt` and the
  others) leave the socket. The CLI and the agent are upgraded together.
- Every command that touches the account needs a running agent (exit 11 without one), `vault
  sync`, `vault status`, `auth status` and `auth logout` included. `password generate` and the
  `config` noun work alone.
- Background sync and the notification connection run whenever a session exists, also while the
  agent is locked. A notification schedules one ordinary, debounced sync; nothing is fetched or
  patched per object. `vault status` reports the background work; the read commands stay silent.
- The agent reads `config.toml` once at start and uses a new `agent` table only. This replaces the
  rule of #48 that the agent never reads the file.

Non-goals: desktop notifications (#67) and SSH; events pushed from the agent to a CLI connection;
fetching or patching one object on a notification; a reload of the configuration without a
restart; the CLI starting the agent (#59); offline or queued writes.

The work started with the pin bump (#189), then the notification contracts (#190) beside the
amendment of the threat model (`TM-DISK-9`), the crate layout and the contexts (#191); then the
design of protocol 2 and the CLI surface (#192) and of the state ownership (#193, after the store
spike #150, which kept JSON: [state-store.md](state-store.md)). Recorded constraints: `TM-DISK-1`
to `TM-DISK-7`, `TM-LEAK-*` and `TM-NET-*` bind the agent, where the work now is.

### Issues

| Issue | Kind | Title | Blocked by |
| :-- | :-- | :-- | :-- |
| #189 | task | Bump the pins, re-verify the contracts | none |
| #150 | spike | Replace the JSON state files with an optimised and robust store | none |
| #190 | spike | Notification channel contracts and the stop-rule tests | #189 |
| #191 | task | Design the move: threat model, crate layout, context hosting | #189 |
| #192 | task | Design protocol 2 and the CLI surface | #191 |
| #193 | task | Design state ownership by the agent | #191, #150 |
| #194 | story | Walking skeleton: the agent owns the state, sign-in and sync | #192, #193 |
| #195 | story | Reads in the agent | #194 |
| #196 | story | Writes in the agent | #195 |
| #197 | story | Periodic sync, its status and the `agent` table | #194 |
| #198 | story | Sync on a server notification | #190, #197 |
| #199 | task | Background-sync acceptance scenario | #196, #198 |
| #208 | story | Several profiles in one agent (design: #66) | #66, #198 |
| #232 | story | Name the selected profile in the hints of warnings | #208 |
| #233 | spike | One agent per account instead of one agent for all | #208 |
| #243 | story | Show which account is failing in `vault status` and `auth list` | #208 |
| #244 | task | Plan the releases after `v0.4.0` | none |
| #200 | task | Close out the milestone | #199, #150, #208, #232, #233, #243, #244 |

### Dependency graph

```text
#189 pin bump -> #190 notification contracts
#189          -> #191 move design -> #192 protocol 2 and CLI design
#191, #150 store spike -> #193 state ownership design
#192, #193 -> #194 skeleton -> #195 reads -> #196 writes
              #194          -> #197 periodic sync
#190, #197 -> #198 notification sync
#196, #198 -> #199 acceptance
#66 design, #198 -> #208 several profiles
#208 -> #232, #233, #243
#199, #150, #208, #232, #233, #243, #244 -> #200 close-out
```

`main` built and passed acceptance after every story: each story removed the old requests and the
CLI-side crates it orphaned, and #196 removed the last ones.

The stop rule was: the agent move and the periodic sync never wait for the notification spike, and
a failed test of #190 would have moved #198 to `Backlog`. All passed
(`bitwarden-contracts.md` section 23.10). The store spike found that no new store was needed.

## 7. `v0.5.0`: one process per account, and easier daily use

Epic: #236. Scope:

- A supervisor with one child process per account, decided in
  [agent-per-account.md](agent-per-account.md) (#233) and delivered under #66.
- Errors and the agent's log say which account they mean, and the log records account events.
- Service units, socket activation, and commands to start and stop the agent (#59).
- Shell completions and man pages (#61).
- Two fixes: the refused TLS handshakes with a private CA (#230), and a command that misses an
  agent that has just started (#231).

Everything in that scope shipped and nothing moved out. Filed during the milestone and left in
`Backlog`: worker sockets without a path (#259), the crate boundaries after the split (#263), the
message for an agent that is slow to answer (#265), tests of the peer check, the answer size limit
and the channel edge cases (#266), and completion of item and folder names (#270).

What shipped:

- `tyr-agent` is a supervisor that starts one `tyr-agent-worker` per profile, behind the same
  socket and protocol `2`. The files of `default` moved to `profiles/default/`.
- Errors name the account (#241) and the agent logs the account events of each profile (#242).
- `tyr agent start`, `stop`, `restart`, `status`, `install` and `uninstall`, systemd and launchd
  units with socket activation, and a `stop` request (#59). Apart from `tyr agent`, no command
  starts the agent. On macOS the default socket path moved.
- `tyr completion generate` and `tyr man generate`, with both in the release archives (#61).
- The two fixes (#230, #231).

Non-goals: the SSH agent (`v0.6.0`), a sandbox around the agent's processes, and bitwarden.com.

The work started with the pin bump (#251), then the design of the supervisor in the documents
(#237), before its code.

### Issues

| Issue | Kind | Title | Blocked by |
| :-- | :-- | :-- | :-- |
| #251 | task | Bump the pins, re-verify the contracts | none |
| #237 | task | Design the supervisor with one agent process per account | #233, #200, #251 |
| #238 | story | `tyr-agent-worker`, the agent of one profile | #237 |
| #239 | story | The supervisor that relays requests to one worker per profile | #238 |
| #267 | task | Move the state directory, socket and program checks out | none |
| #268 | story | The supervisor: its relay and the life of its workers | #267 |
| #269 | story | The requests for every profile in the supervisor | #268 |
| #240 | story | Run one agent process per account | #239, #269 |
| #241 | story | Name the account in CLI errors about one profile | none |
| #242 | story | Log the account events of each profile | none |
| #230 | fix | No refused TLS handshake with a private CA | none |
| #231 | fix | A command that misses an agent that has just started | none |
| #257 | fix | A passphrase shape test that failed on hyphenated words | none |
| #61 | story | Shell completions and man pages | none |
| #59 | story | Service units, socket activation, start and stop commands | #237, #240, #61 |
| #252 | task | Close out the milestone | #230, #231, #240, #241, #242, #257, #59, #61 |

### Dependency graph

```text
#251 pin bump, #233, #200 -> #237 supervisor design
#237 -> #238 worker -> #239 supervisor (#267 -> #268 -> #269)
#239, #269 -> #240 one process per account
#237, #240, #61 -> #59 units, start and stop
#230, #231, #240, #241, #242, #257, #59, #61 -> #252 close-out
```

## 8. `v0.6.0`: SSH agent and graphical client

### SSH agent

Epic: #45. Scope: read the SSH-key item type; serve identities and signatures on a separate
socket; refuse while locked; optional per-key confirmation, off by default; a `tyr ssh` noun;
create and import SSH keys.

Non-goals: agent-forwarding features, certificates, and hardware-backed keys.

Children: none yet, apart from the spike on servers that refuse a client offering many keys (#72).

First step: the pin bump, then amend the threat model and vet the signature crates. #72 is answered
before the contract of the SSH agent is written. Recorded constraints: `TM-SSH-1` to `TM-SSH-5`
and `TM-CRYPTO-4` (`threat-model.md` section 11).

### Graphical client

Epic: #285. Scope: `tyr-gui`, a graphical client beside `tyr`. It reaches an account only through
`tyr-agent-client` and holds no user key, no state file and no network code (`crate-layout.md`
section 3, "The graphical client").

Non-goals: shipping `tyr-gui` in the release archives or building it for the static musl targets;
changing the clipboard behaviour of `tyr` (#62) or its English output; asking for the master
password again to move between profiles that are already unlocked.

Children:

- #286: the client that reads a vault and changes nothing of it: sign-in, unlock, lock, sync and
  sign-out, the vault and its items, the copy of a username and a password (`TM-LEAK-8`), the
  accounts the agent knows, and the start of the agent.
- #287: create, edit, delete and restore login items.
- #288: create, rename and delete folders.
- #289: generate passwords and passphrases.
- #290: a button that copies the verification code, and folders that fold.
- #291 (spike): gpui or iced, how the client is packaged for Linux outside musl and for macOS, and
  whether it can deny inspection (`TM-MEM-7`).
- #313: a gate of `just lint` for the crypto crates gpui brings (`TM-CRYPTO-1`), after #286.

Decided in the review of #284 (2026-12-30): #287 to #290 and #313 stay in `v0.6.0`, beside #45
and #286, and the milestone closes with all of them.
Recorded constraints: `TM-LEAK-8` for the clipboard, `TM-LEAK-5` and `TM-ACTOR-8` for the start of
the agent, `TM-CRYPTO-1` for the crates gpui brings and the limit of `TM-MEM-8` for what the window
shows (`threat-model.md`), and the tree gates of `tyr-gui` (`crate-layout.md` section 3).

## 9. `v0.7.0`: more vault content

Epic: #246. Scope, in this order:

- Secure notes, cards, identities and custom fields (#51): read, create, edit and delete.
- Attachments (#53): list, download, upload and delete.

Non-goals: organizations and collections, sends, and import and export.

First step: the pin bump, then the contracts of the new fields, the attachment keys and the file
endpoints, before any code. Recorded constraints: every new field is SECRET unless classified
otherwise (`TM-LEAK-3`), attachment bytes are SECRET (`TM-LEAK-6`), no decrypted attachment goes
to disk by default (`TM-DISK-2`), and the `--json` documents grow in `cli-output.schema.json`
first.

## 10. `Backlog`

Unscheduled items belong to the `Backlog` milestone and have no parent and no blockers. Nothing
waits on them. They are listed by title; their issues are created once the milestone exists.

- A guided field-by-field dialogue (wizard) for `item create` and `item edit` (#157)
- Pseudo-terminal tests of the `item edit` secret prompt and Ctrl-C (#182)
- Support organizations and collections
- Support sends
- Support the email second factor
- Support hardware second factors (Duo, YubiKey, WebAuthn)
- Support SSO login
- Support API-key login
- Store the refresh token in the OS keyring (`TM-DISK-8`)
- Add clipboard support to `tyr` (#62). The window of `tyr-gui` has its own, which is not this
  item (`TM-LEAK-8`, #286)
- Design one architecture for translated messages in `tyr` and `tyr-gui` (#292, a spike)
- Let each user of `tyr-gui` choose whether a folder that does not exist is shown over the ones named
  under it (#312)
- Support Windows
- Support self-hosted official Bitwarden servers
- Publish to crates.io and distro packages
- Raise desktop notifications from the agent

An item gets a parent epic and a real milestone when it is scheduled.

## 11. Rules for changing the roadmap

- Milestones are declared in `tools.toml` and applied with `tools repo sync`; none is created by
  hand.
- Protocol first: a contract is documented, with its source, before it is implemented
  (`AGENTS.md`).
- Every later milestone starts by bumping the reference pins from #15, re-verifying the contracts,
  and regenerating the vectors.
- A scope change amends the epic and this document in the same PR.

## 12. Risks

- **macOS hardening rests on one tested version.** `PT_DENY_ATTACH` was tested on macOS 26.7.3
  (`threat-model.md` section 4).
- **Upstream drift.** Vaultwarden and Bitwarden change without notice; the pinned vectors and the
  scheduled live test (#20) are the alarms.
- **bitwarden.com is not supported.** Throwaway accounts exist (`docs/live-accounts.md`), but the
  version floor and the V2 account encryption block it (section 4, #121).
- **The process that holds a user key is also on the network.** Since `v0.4.0` it talks to the
  server, parses its answers and reads and writes the state (`TM-DISK-9`, `threat-model.md`
  section 3, accepted risks). From `v0.5.0` each account has a process of its own, which is not
  a boundary without a sandbox.
- **The service units were tried narrowly.** Not in a real login session, after a reboot, on a
  real Nix install or on a Mac other than the CI runner.
- **The notification channel was tried narrowly.** Over TLS only against a Vaultwarden serving TLS
  itself with a private CA, not behind a reverse proxy or with a public CA; the periodic sync does
  not depend on it.

## 13. References

- [bounded-contexts.md](bounded-contexts.md), [crate-layout.md](crate-layout.md)
- [ipc-contract.md](ipc-contract.md), [cli-surface.md](cli-surface.md)
- [bitwarden-contracts.md](bitwarden-contracts.md), [threat-model.md](threat-model.md)
- Issues #1 (epic), #2 (this roadmap's parent), #4 (`v0.1.0`)
