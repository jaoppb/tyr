# Threat model

## 1. Purpose, scope, and how to cite a requirement

`tyr` is an unofficial Bitwarden CLI and secret agent. A long-running agent process that holds
vault keys ships in `v0.1.0`, so the boundaries it implements are fixed here, before any feature
issue starts.

This document is the threat model for `tyr`. It states what is protected, against whom, and
which rules every feature must follow. It does not define a protocol, a socket path, a command
or a crate layout; section 12 lists who owns those.

### Requirements

- Every normative statement is a requirement with a stable ID, written with the words MUST,
  MUST NOT, SHOULD and MAY as defined in [RFC 2119][rfc2119] and [RFC 8174][rfc8174].
- ID families: `TM-ASSET`, `TM-ACTOR`, `TM-MEM`, `TM-DISK`, `TM-SOCK`, `TM-LEAK`, `TM-CRYPTO`,
  `TM-NET`, `TM-REL`, `TM-SSH`, each followed by a number.
- IDs are never renumbered and never reused. A withdrawn requirement keeps its ID and is marked
  withdrawn.
- Each requirement carries a **tier** and the **milestone** that delivers it:
  - `mandatory`: the feature MUST NOT ship, or the agent MUST refuse to run, without it;
  - `best-effort`: it is applied where the platform allows and a failure is reported, not fatal;
  - the milestone is `v0.1.0`, a later version, or `not yet`.
- Feature issues cite the IDs they implement. The protection table in section 10 is built from
  the same IDs.
- This document is written in the project's own words. It copies nothing from
  `bitwarden/clients`, `vaultwarden`, `bitwarden/sdk-internal` or `rbw`.

## 2. Assets

| Asset | May live in | Lifetime |
| :-- | :-- | :-- |
| Master password | Memory of the process that reads it, then the agent | Zeroized as soon as the user key is unwrapped |
| Master key, stretched master key, master password hash | Memory only | Zeroized as soon as the user key is unwrapped (the hash: as soon as the login request is sent) |
| User key (64 bytes) | Agent memory only | Until lock, logout, agent exit, or idle timeout |
| Decrypted field values | Agent or CLI memory only | Zeroized after use; never written to disk |
| Content-encryption key of a blob cipher, and its decrypted content (#152) | Agent memory only; the fields a command asked for then go to the CLI as any decrypted value | Zeroized when the request is answered; never written to disk, and the cache keeps the blob sealed. A blob's TOTP secret never leaves the agent |
| Item secrets typed for a write (password, TOTP secret, notes) and generated values | CLI memory on their way to the agent (`encrypt`) or to stdout | Zeroized after sending or printing; never written to disk; never in argv or the environment |
| TOTP seeds | Agent memory; a seed typed for a write is also in the CLI's memory on its way to `encrypt` | Zeroized after use (the typed one: after sending); never written to disk; a stored seed is never decrypted for, or sent to, the CLI |
| TOTP codes | Agent or CLI memory only | Zeroized after use; never written to disk |
| Access token | Memory only | Until it expires, or logout |
| Refresh token | Disk, in a `tyr`-owned state file | Until logout |
| Cached vault, with the user id | Disk: the server's own cipher objects, unchanged, and the user's UUID | Until logout |
| Device identifier | Disk | Kept across logout |

- `TM-ASSET-1` (mandatory, `v0.1.0`): The assets above MUST live only where the table allows
  and MUST NOT outlive the lifetime in the table.
- `TM-ASSET-2` (mandatory, `v0.1.0`): The device identifier MUST be a random UUID generated
  locally on first use. It MUST NOT be derived from hardware and MUST NOT be taken from `rbw`.
  It is not a secret and is classed PRIVATE (section 7).

## 3. Trust boundaries and attackers

### Boundaries

- **Terminal or pinentry:** where the user types the master password and where decrypted values
  are printed. `tyr` trusts it.
- **Agent socket:** the local channel between the CLI and the agent (section 6).
- **Local disk:** everything `tyr` persists (section 5).
- **Network and server:** everything past the TLS connection (section 9).

### Attackers

| Attacker | In scope | What `tyr` promises |
| :-- | :-- | :-- |
| Network attacker (passive or active) | Yes | Cannot read or alter traffic (see section 9) |
| Another local user (not root) | Yes | Cannot connect to the agent, cannot read `tyr` files or the socket |
| Someone who obtains the disk, a backup, or a core file | Yes | Gets the refresh token, metadata and the encrypted vault; no key and no decrypted value. What remains is an offline guessing attack on the master password, bounded by the KDF floor owned by #15 (section 12) |
| The server | Partly | It sees ciphertext and metadata. Rules against a malicious server (downgrade, unauthenticated types) are #15's |
| A process running as the same user | **No** | No guarantee. It can ask the unlocked agent for secrets exactly as the CLI does. Hardening is applied anyway as defence in depth, with no claim attached. Same stance as `ssh-agent` and `gpg-agent` |
| root, kernel, hypervisor, physical access to a running unlocked machine, a compromised terminal or pinentry binary, malicious dependencies | No | Stated as out of scope |

- `TM-ACTOR-1` (mandatory, `v0.1.0`): A network attacker MUST NOT be able to read or alter
  traffic between `tyr` and the server (section 9).
- `TM-ACTOR-2` (mandatory, `v0.1.0`): Another local user, without root, MUST NOT be able to
  connect to the agent or read any `tyr` file or the agent socket.
- `TM-ACTOR-3` (mandatory, `v0.1.0`): Someone who obtains the disk, a backup or a core file
  MUST NOT obtain any key or decrypted value from it. The refresh token and the metadata
  allowed by `TM-DISK-3` are exposed; this residual risk is accepted.
- `TM-ACTOR-4` (mandatory, `v0.1.0`): A malicious server MUST NOT learn more than ciphertext
  and the metadata allowed by `TM-DISK-3`. The rules that detect a malicious server belong to
  #15.
- `TM-ACTOR-5` (mandatory, `v0.1.0`): A process running as the same user is out of scope.
  `tyr` makes no promise against it. Other requirements apply hardening against it as defence
  in depth only.
- `TM-ACTOR-6` (mandatory, `v0.1.0`): The agent MUST NOT try to tell the real `tyr` CLI from
  another same-user process. It MUST NOT check the peer PID or the peer executable. This is a
  stated non-goal.
- `TM-ACTOR-7` (mandatory, `v0.1.0`): root, the kernel, a hypervisor, physical access to a
  running unlocked machine, a compromised terminal or pinentry binary, and malicious
  dependencies are out of scope.
- `TM-ACTOR-8` (mandatory, from the release that adds pinentry, #46): The pinentry program is
  opt-in and resolved only from the `pinentry.program` key of the configuration file: an absolute
  path, used as written. `tyr` MUST NOT search `PATH`, accept a bare name, or let an environment
  variable, a flag or another file choose or override it. Before every start `tyr` MUST resolve
  symbolic links and refuse a program that is not a regular executable file owned by the user or
  by root with no group or other write bit, or whose directory is not owned by the user or by
  root with no group or other write bit, and MUST start nothing then. A pinentry that cannot be
  used MUST NOT fall back to another prompt. `pinentry-protocol.md` defines the check and the
  dialogue. A same-user process that replaces the program, and a compromised pinentry binary,
  are out of scope under `TM-ACTOR-5` and `TM-ACTOR-7`.

## 4. Memory

Whether decryption runs in the CLI or in the agent is #5's decision. The requirements below are
written so they hold either way: where a rule names the agent, it applies to whichever process
holds the user key.

### Retention and lifetime

- `TM-MEM-1` (mandatory, `v0.1.0`): The agent MUST keep the user key only. It MUST NOT keep the
  master password, the master key, the stretched master key or the master password hash.
  Unlocking again MUST need the master password.
- `TM-MEM-2` (mandatory, `v0.1.0`): The agent MUST zeroize the user key after an idle period
  that restarts on each successful use. The default is **15 minutes**. The setting's name and
  where it is configured belong to #5 and #7.
- `TM-MEM-3` (mandatory, `v0.1.0`): **Lock** MUST zeroize the user key and every decrypted
  value the agent holds. Tokens and the ciphertext cache stay, so unlock needs only the master
  password.
- `TM-MEM-4` (mandatory, `v0.1.0`): **Logout** MUST lock, then delete the refresh token file
  and the cached vault, and drop the access token. It MUST keep the server URL, the email and
  the device identifier. Deletion is `unlink`. No secure erase is promised on SSDs or
  copy-on-write filesystems, and a deleted file may remain recoverable there.
- `TM-MEM-5` (mandatory, `v0.1.0`): **Agent exit**, normal or through a handled signal, MUST
  zeroize the same material as lock.
- `TM-MEM-12` (mandatory, `v0.1.0`, widened in `v0.3.0`): The master password crosses the agent
  socket on requests that carry it. The agent MUST zeroize it after use, and the CLI MUST zeroize
  its own buffer of it after sending. All other secrets the CLI handles briefly (a printed value, a
  token) follow the same rule. From `v0.3.0` that covers item plaintext on both ends: the values of
  an `encrypt` request (a password, a TOTP secret typed for a write, notes) are zeroized by the CLI
  after sending and by the agent after use, and a value generated by `tyr password generate` is
  zeroized by the CLI after printing. A TOTP secret typed for a write is the one case where a seed
  is in the CLI's memory (D15): the CLI sends it, zeroizes it, and never parses it; the agent parses
  it (`bitwarden-contracts.md` section 18) before it encrypts it. A stored seed is still never
  decrypted for, or sent to, the CLI. Such a value crosses the socket as base64 of its bytes, never
  as a plain JSON string, so that no ordinary string type holds it. **`--stdin-json` is the weaker
  path** (#132): the document is read into a zeroizing buffer and each secret string is copied out
  into a zeroizing value, but the JSON parser makes intermediate copies that `tyr` cannot zeroize.
  That guarantee is best effort for that path; the line flags are the path with the full one, and
  `cli-surface.md` section 3.19 says so to the user.

### Hardening tiers

- `TM-MEM-6` (mandatory, `v0.1.0`, Linux and macOS): The agent MUST disable core dumps by
  setting `RLIMIT_CORE` to 0. If it cannot, it MUST refuse to start.
- `TM-MEM-7` (mandatory, `v0.1.0`, Linux and macOS): The agent MUST make its process
  non-dumpable and deny debugger attach: `PR_SET_DUMPABLE` set to 0 on Linux, `PT_DENY_ATTACH`
  on macOS. If it cannot, it MUST refuse to start.
- `TM-MEM-8` (mandatory, `v0.1.0`): Every type that holds a SECRET MUST zeroize on drop and
  MUST NOT implement `Clone`, `Debug`, `Display` or any serialization that exposes the value.
- `TM-MEM-9` (best-effort, `v0.1.0`, Linux and macOS): The agent SHOULD `mlock` the pages that
  hold key material, against swap. On failure it MUST warn once and continue.
- `TM-MEM-10` (best-effort, `v0.1.0`, Linux): The agent SHOULD mark the pages that hold key
  material with `MADV_DONTDUMP`. On failure it MUST warn once and continue.
- `TM-MEM-11` (mandatory, `v0.1.0`): The CLI process handles secrets briefly. It MUST obey
  `TM-MEM-6` and `TM-MEM-8` too; it MUST disable core dumps.
- `TM-MEM-13` (mandatory, `v0.1.0`): A release MUST be able to state which of the protections
  above are absent on each platform. The protection table (section 10) lists each with its tier
  and platform.

### Key pages

"The pages that hold key material" of `TM-MEM-9` and `TM-MEM-10` are the pages of the **resident
slot**: the `Keyring` value (it contains `Custody`, which contains the user key) inside the
shared state of `tyr-agent-server`. Its address does not change while the agent runs. The agent
protects it once, at start, after it binds the socket and before it serves, while it is still
locked (`tyr-hardening`, `protect_pages`). The range is the bytes of the value rounded out to
whole pages, so other heap data on those pages is locked and excluded from dumps as well. Each
failure logs one `warn` line and the agent continues; neither call is retried. The agent logs one
`info` line when it starts, `hardening: core_dumps=off inspection=denied mlock=<outcome>
dontdump=<outcome>`, with `applied`, `failed` or `unsupported` as the outcome: the run-time
counterpart of the platform table in section 10.

**Recorded limit.** Transient copies are neither locked nor marked: the stack and heap of the
unlock worker (the master password, the master key, the stretched key and the user key on its way
to the slot), the Argon2 memory, decrypted values and the IPC buffers. They live briefly and are
zeroized on drop (`TM-MEM-8`, `TM-MEM-12`). Core dumps are prevented for the whole process by
`TM-MEM-6` and `TM-MEM-7`; what remains is swap during that window. There is no secret allocator,
no `mlockall` and no raise of `RLIMIT_MEMLOCK`.

### Facts checked against the man pages

- `PR_SET_DUMPABLE` set to a value other than 1 changes the ownership of the `/proc/<pid>/*`
  files of the process to `root:root` ([`proc(5)`][man-proc], [`prctl(2)`][man-prctl]). That
  keeps another same-user process from reading `/proc/<pid>/mem` and similar files without
  privilege. It is defence in depth under `TM-ACTOR-5`, not a guarantee against a same-user
  process, which can still use the agent.
- `RLIMIT_CORE` set to 0 prevents a core file from being written
  ([`setrlimit(2)`][man-setrlimit], [`core(5)`][man-core]). A non-dumpable process also writes
  no core file.
- `mlock` can fail when the `RLIMIT_MEMLOCK` limit is too low ([`mlock(2)`][man-mlock]); that
  is why it is best-effort. `MADV_DONTDUMP` is Linux-only ([`madvise(2)`][man-madvise]).
- On macOS, `PT_DENY_ATTACH` is documented in [`ptrace(2)`][man-ptrace-macos]: it denies later
  traces by the parent. **Tested on 2026-12-15** by the `macOS Hardening` job of CI (#33) on
  macOS 26.7.3 (build 25G342), arm64: the test starts the real `tyr-agent` and runs
  `lldb --batch -p <pid>`. The attach to the agent failed (`error: attach failed: lost
  connection`), while the same command attached to an unprotected control process (`sleep`).
  Outcome: attach **denied**, so `TM-MEM-7` stays mandatory on macOS. The test runs on every pull
  request; if a later macOS release makes it fail, `TM-MEM-7` becomes best-effort on macOS, with
  the reason recorded here, and the change follows `TM-REL-2`.

## 5. Disk

- `TM-DISK-1` (mandatory, `v0.1.0`, changed in `v0.3.0`): The cache MUST hold the sync payload
  exactly as the server encrypted it. Read per cipher object since `v0.3.0`: every cipher object
  the cache stores is the JSON text the server sent for it, unchanged, so each encrypted field in
  it is the server's ciphertext, unchanged (`local-state.md` section 3). Before `v0.3.0` it was
  read per field of a parsed item.
- `TM-DISK-2` (mandatory, `v0.1.0`): No decrypted field MUST reach disk. That rules out a
  plaintext index of names or URIs, temporary files with decrypted content, and a decrypted
  export.
- `TM-DISK-3` (mandatory, `v0.1.0`, restated in `v0.3.0`): Plaintext metadata on disk is a closed
  list: server URL, email, KDF type and parameters, device identifier, state file format version,
  extra CA file path, revision dates, item and folder UUIDs, time of the last sync, the user id (a
  UUID), and what the server's own cipher objects carry in clear: the cipher type, the
  organization id, the folder id, the deletion date, the `favorite` and `reprompt` flags, the URI
  match rules and any other plaintext field of the object. Anything else on disk MUST be ciphertext
  or MUST NOT be stored. What a disk attacker learns from the cipher objects that he did not learn
  from the parsed items of `v0.2.0`: which items are cards, identities, secure notes and SSH keys,
  which belong to an organization, which are in the trash and when they were deleted, which have
  a reprompt, and how many of each. Names, usernames, URIs and every secret stay ciphertext.
- `TM-DISK-4` (mandatory, `v0.1.0`): The refresh token MUST be stored in a `tyr`-owned state
  file. The access token MUST NOT be written to disk.
- `TM-DISK-5` (mandatory, `v0.1.0`): Every `tyr` file that holds a token or the cache MUST be
  mode `0600` inside a directory of mode `0700` owned by the user.
- `TM-DISK-6` (mandatory, `v0.1.0`): Such a file MUST be written atomically: write to a
  temporary file in the same directory, then rename. The temporary file MUST meet `TM-DISK-5`
  from creation.
- `TM-DISK-7` (mandatory, `v0.1.0`): `tyr` MUST refuse to read a token or cache file that is
  owned by another user or is readable by group or others. From `v0.3.0` the cache is an input to
  requests that change the server (a write sends the cipher objects it keeps, `cli-surface.md`
  sections 3.18 to 3.26), so a cache
  that an attacker could edit would be written back. The actor this trusts is the user: a file the
  user's own account can write is as trusted as the user's session (`TM-ACTOR-5` is unchanged,
  and `TM-DISK-7` plus `TM-DISK-5` keep every other user out). `tyr` does not authenticate the
  cache against the server beyond what the server itself checks of the request.
- `TM-DISK-8` (best-effort, `not yet`): The refresh token SHOULD move to an OS keyring (Secret
  Service on Linux, Keychain on macOS). It is not part of `v0.1.0` (section 11).
- `TM-DISK-10` (mandatory, from the release that adds the `config` noun, #48): `tyr` MUST refuse to
  read its configuration file when the file or the `tyr` directory that holds it is not owned by
  the user or by root, or has a group or other write bit, or when the file is not a regular file.
  Symbolic links are followed and the target is checked (dotfile managers link the file). The rule
  protects integrity, not confidentiality: nobody else may choose what `tyr` reads, and a key may
  name a program to run (`TM-ACTOR-8`, #46). When a symbolic link is followed, for the `tyr`
  directory or for the file, the directory that holds the resolved target MUST also be owned by
  the user or by root with no group or other write bit, or be sticky (such as `/nix/store`, where
  others cannot remove or rename what they do not own): otherwise another user could swap the
  file and choose the program. Writing is stricter: `tyr config set` and
  `unset` refuse a symbolic link or any owner but the user, and write atomically as `TM-DISK-6`.
  The configuration file is user-authored, holds no secret, and is outside the closed list of
  `TM-DISK-3` (it is not state written by `tyr` about the account); `cli-surface.md` section 13
  defines it.
- `TM-DISK-11` (mandatory, `v0.3.0`): The commands that change `session.json`, `account.json` or
  `vault.json`, or give a key to the agent, MUST take one exclusive advisory lock on the `lock`
  file of the state directory, MUST read again under it whatever they decided on before, MUST NOT
  hold it while a prompt is open or take it while holding it, and MUST give up after a bound with
  a failure that changed nothing (`state_busy`). A pure reader and `vault lock` MUST NOT take it.
  The lock file is mode `0600` under `TM-DISK-5` and `TM-DISK-7`, holds nothing, and is never
  deleted. Its purpose is integrity, not confidentiality: it keeps a logout from being undone by a
  write in flight, two logins from overwriting each other, and an unlock from handing a key back
  after a logout. `local-state.md` section 6 defines it.

The paths and the format of the state files are in `local-state.md`.

## 6. Agent socket

The path and the protocol are #5's. The requirements below are what #5's contract MUST satisfy,
for every path the agent can end up using, including a fallback directory and an override.

- `TM-SOCK-1` (mandatory, `v0.1.0`): The socket MUST live in a directory owned by the user with
  mode `0700`. The agent creates it if it is missing. If it exists with another owner or a looser
  mode, or if it is a symbolic link, the agent MUST refuse to start.
- `TM-SOCK-2` (mandatory, `v0.1.0`): The socket file MUST be mode `0600`, created under a
  restrictive umask so it is never briefly wider.
- `TM-SOCK-3` (mandatory, `v0.1.0`): On every accepted connection the agent MUST read the peer
  credentials (`SO_PEERCRED` on Linux, `getpeereid` on macOS) and close the connection unless
  the peer UID equals its own UID. See [`unix(7)`][man-unix] and
  [`getpeereid(3)`][man-getpeereid].
- `TM-SOCK-4` (mandatory, `v0.1.0`): The agent MUST NOT use an abstract-namespace socket, which
  has no file permissions ([`unix(7)`][man-unix]).
- `TM-SOCK-5` (mandatory, `v0.1.0`): A stale socket file MUST be removed only after checking
  that it is a socket owned by the user in that directory.
- `TM-SOCK-6` (mandatory, `v0.1.0`): The directory rule of `TM-SOCK-1` applies to a runtime
  directory under `XDG_RUNTIME_DIR` ([XDG Base Directory Specification][xdg]), to a per-user
  fallback under the system temporary directory, and to a path given by an override, alike.
- `TM-SOCK-7` (mandatory, `v0.1.0`): The master password crosses the socket on the requests
  that carry it (#5 decides which). They MUST be covered by `TM-MEM-12` on both ends.
- `TM-SOCK-8` (mandatory, `v0.1.0`): root is out of scope under `TM-ACTOR-7`.
- `TM-SOCK-9` (mandatory, `v0.1.0`): The CLI MUST apply the directory rule of `TM-SOCK-1` and
  check that the socket file is a socket owned by the user before it connects, and MUST NOT
  connect otherwise. It treats the agent as unreachable and warns on stderr naming the
  directory. Otherwise a planted socket could collect the master password sent by `unlock`.

## 7. Leak paths and redaction

Three classes. Anything not classified is treated as SECRET.

| Class | Data | Rule |
| :-- | :-- | :-- |
| SECRET | Master password, master password hash, all keys, access and refresh tokens, TOTP seeds and codes, decrypted field values, cipherstring bodies, a raw cipher object (it holds cipherstring bodies), item plaintext on its way to `encrypt` (a password, a TOTP secret, notes), generated passwords and passphrases, HTTP `Authorization` headers, HTTP request and response bodies | Never in a log at any level, an error message, a panic message, or `Debug` output |
| PRIVATE | Email, item and folder names, URIs, usernames, device identifier, state directory and file paths, extra CA file path, the configuration file path and its values (the pinentry program and its arguments included) | Only in logs at debug level. Never in an error shown by default |
| PUBLIC | Server host, KDF type and parameters, UUIDs (the user id included), revision dates, the time of the last sync, HTTP status codes, error kinds, counts, timings, the agent socket path and its directory | Always allowed |

- `TM-LEAK-1` (mandatory, `v0.1.0`): SECRET data MUST NOT appear in a log at any level, in an
  error message, in a panic message or in `Debug` output.
- `TM-LEAK-2` (mandatory, `v0.1.0`): PRIVATE data MUST appear only in logs at debug level and
  MUST NOT appear in an error shown by default.
- The picker of `item get` and `item totp` (`cli-surface.md` section 6.1, #49) is a display the
  person asked for, not an error or a log: with `cli.picker` on it writes item names, usernames and
  folder names (PRIVATE) to the controlling terminal only, never to stdout or stderr, with control
  characters replaced, and erases them when it closes. A terminal that records its output keeps
  them.
- `TM-LEAK-3` (mandatory, `v0.1.0`): Data not classified in the table MUST be treated as
  SECRET. A feature that adds a kind of data classifies it in this table in the same PR.
- `TM-LEAK-4` (mandatory, `v0.1.0`, widened in `v0.3.0`): The master password, TOTP codes and tokens
  MUST NOT be accepted as a command-line argument or an environment variable, in any command. From
  `v0.3.0` no item secret (a password, a TOTP secret, notes) is accepted in argv or the environment
  either: a write takes them through a prompt, a line flag on stdin (`--password-stdin`,
  `--totp-stdin`, `--notes-stdin`) or the `--stdin-json` document on stdin (`cli-surface.md` section
  3.19; #132 amends D6, which had the non-secret fields as flags and the secrets as prompts or
  stdin, to three input paths with the same validation). The allowed channels are pinentry, a TTY
  with echo off, or stdin when the user asks for it explicitly. #7 chooses among them. The
  non-secret flags of a write (name, username, URI, folder) are PRIVATE data in argv and in the
  shell history; `tyr` cannot keep them out. A TOTP secret is an item secret under this rule: it is
  typed or piped, never an argument.
- `TM-LEAK-5` (mandatory, `v0.1.0`): Secrets MUST NOT be passed to a child process through argv
  or the environment. The only child process `tyr` starts is the configured pinentry (#46): its
  `argv` is the program and the configured arguments, its environment is inherited unchanged, and
  the secret travels only on the pipe it answers on. `tyr-agent` starts none. Pinentry is never
  asked to cache the password or hand it to a keyring.
- `TM-LEAK-6` (mandatory, `v0.1.0`): A decrypted value MUST be written to stdout only by a
  command whose purpose is to print it. Nothing SECRET MUST go to stderr.
- `TM-LEAK-7` (mandatory, `v0.1.0`): Fixtures, tests, docs, issues and PR text MUST use
  synthetic data only: no real credentials, tokens, device identifiers, emails or sync
  payloads. The same rule is #15's for its vectors.

## 8. Crypto crates

- `TM-CRYPTO-1` (mandatory, `v0.1.0`): The crates in the table below are a closed allowlist. A
  crate that is not on it MUST NOT be used until this document is amended.
- `TM-CRYPTO-2` (mandatory, `v0.1.0`): Primitives MUST come from the RustCrypto organisation,
  plus `subtle` for constant-time comparison (maintained by the `dalek-cryptography`
  organisation and used throughout RustCrypto) and `getrandom` for the OS random source. TLS is
  `rustls` with the provider chosen below.
- `TM-CRYPTO-3` (mandatory, `v0.1.0`): No hand-rolled primitives. Block-cipher modes, MACs and
  KDFs MUST be called from one crypto crate only. Which crate that is belongs to #14.
- `TM-CRYPTO-4` (mandatory, `v0.1.0`): RSA, anything for organisations, and the signature crates
  the SSH agent needs are **not vetted yet**. They MUST NOT be used before an amendment.
- `TM-CRYPTO-5` (mandatory, `v0.1.0`): Pinned versions MUST be the current major (or minor, for
  `0.x` crates) on the table. A new advisory that affects `tyr`'s use is handled under
  `TM-REL-2`.

Note for #3: enforce the allowlist with `cargo-deny`. This spike adds no configuration.

### Allowlist

Checked on **2026-12-12** against [crates.io][cratesio], each crate's repository, and the
[RustSec advisory database][rustsec] (clone at commit `9af89d8`, dated 2026-12-11). "Open
advisories" means advisories whose affected range includes the pinned version; withdrawn and
informational notices are named separately.

| Crate | Purpose in `tyr` | Pin | Licence | Third-party audit | Open RustSec advisories (2026-12-12) |
| :-- | :-- | :-- | :-- | :-- | :-- |
| `pbkdf2` | PBKDF2 KDF | 0.13 | MIT OR Apache-2.0 | None found; the [repository][rc-ph] says it has no formal review | None |
| `argon2` | Argon2id KDF | 0.6 | MIT OR Apache-2.0 | None found; same repository ([rc-ph][rc-ph]) | None |
| `hkdf` | Key expansion for the stretched master key | 0.13 | MIT OR Apache-2.0 | None found ([repository][rc-kdf]) | None |
| `aes` | AES block cipher | 0.9 | MIT OR Apache-2.0 | [NCC Group review, 2020][ncc], linked from the [`aes` README][rc-bc], which says `aes` has had a third-party audit; the review's title names AES-GCM and ChaCha20Poly1305 implementations | None |
| `aes-gcm` | AES-256-GCM, for blob ciphers (#152); called from `tyr-crypto` only | 0.11 | MIT OR Apache-2.0 | The [NCC Group review, 2020][ncc] covers the AES-GCM implementation, on an older version ([repository][rc-aead]) | None at 0.11.0 (`cargo deny`, 2026-12-22). Brings `aead`, `ctr`, `ghash`, `polyval` and `universal-hash`, all RustCrypto |
| `cbc` | CBC mode | 0.2 | MIT OR Apache-2.0 | None found ([repository][rc-bm]) | None |
| `hmac` | HMAC | 0.13 | MIT OR Apache-2.0 | None found ([repository][rc-macs]) | None |
| `sha2` | SHA-256 and SHA-512 | 0.11 | MIT OR Apache-2.0 | None found ([repository][rc-hashes]) | None. [RUSTSEC-2021-0100][ra-sha2] is patched in 0.9.8 |
| `sha1` | HMAC-SHA1 for TOTP only ([RFC 6238][rfc6238]) | 0.11 | MIT OR Apache-2.0 | None found ([repository][rc-hashes]) | None. Not for any other use. Pin `0.11` confirmed for #92 (2026-12-16); called from `tyr-crypto` only |
| `subtle` | Constant-time comparison | 2 (2.6) | BSD-3-Clause | None found ([repository][subtle]) | None |
| `base64ct` | Base64 of cipherstring parts, the master password hash and IPC payloads | 1 (1.8) | Apache-2.0 OR MIT | None found ([repository][rc-utils]) | None |
| `zeroize` | Zeroization on drop | 1 (1.9) | Apache-2.0 OR MIT | None found ([repository][rc-utils]) | None |
| `getrandom` | OS random source; the device identifier (`TM-ASSET-2`), and from `v0.3.0` the IVs and keys of `encrypt` (agent) and the generator (CLI), through `tyr-random` | 0.4 (0.4.4 pinned) | MIT OR Apache-2.0 | None found ([repository][getrandom]) | None |
| `rustls` | TLS client | 0.23 (0.23.49 resolved) | Apache-2.0 OR ISC OR MIT | [Cure53, May and June 2020][cure53], in the [rustls repository][rustls-audit]; older than the current code | None at 0.23.49. Seven advisories exist, all patched at 0.23.46 or earlier (for example [RUSTSEC-2026-0349][ra-rustls]); pin 0.23.46 or newer |
| `aws-lc-rs` | rustls crypto provider (chosen below) | 1 (1.20.0 resolved; `aws-lc-sys` 0.48.0) | ISC AND (Apache-2.0 OR ISC) | None found for the crate. The underlying AWS-LC has FIPS validation, which is not an audit | None for `aws-lc-rs`. `aws-lc-sys` advisories are patched at 0.39.0 or earlier; the dependency MUST resolve to 0.39.0 or newer |
| `rustls-webpki` | Certificate verification, pulled in by `rustls` | 0.103 (0.103.17 resolved) | ISC | None found | None at 0.103.17; latest patched floor is 0.103.16 ([RUSTSEC-2026-0382][ra-webpki]) |
| `webpki-roots` | Bundled root certificates (chosen below) | 1 (1.0.12 resolved) | CDLA-Permissive-2.0, allowed for this crate only by one exception in `deny.toml` | None found | None at 1.0.12; [RUSTSEC-2026-0381][ra-roots] is patched at 1.0.10 |

Notes:

- None of the crates is unmaintained or has an unfixed advisory that affects `tyr`'s use, so
  none is kept off the list. `ring` has an informational "unmaintained" notice
  ([RUSTSEC-2025-0010][ra-ring]) that does not apply to versions from 0.17 on; it is not on the
  list because of the provider choice below, not because of the notice.
- The advisory status is a snapshot. Nothing re-checks it until `cargo-deny` runs in CI (#3).
- A "none found" audit entry means a search of the repository, crates.io and the web found
  none. It does not mean the code is unsound.

### Parsing a blob cipher (#152)

A blob cipher is server-supplied input parsed in the process that holds the user key. The CLI reads
only its JSON container (`tyr-cipher-json`) and the agent parses no JSON: it receives the three
strings and reads the CBOR and COSE with `tyr-blob`, a strict decode-only reader of the project's
own, so no CBOR or COSE dependency is on the allowlist. It is safe Rust (`unsafe_code` is
forbidden), has no panicking path, reads definite lengths only, refuses tags, floats and other
simple values, bounds the depth and the input size and pre-allocates nothing from a declared length
(property tests). The envelope's outer structure and the protected header are parsed before
authentication; the content only after it. The worst case is a refused blob. No official client
writes a blob on an account `tyr` can unlock today, so this is reachable for real users only
once #121 lands.

### rustls provider

`TM-CRYPTO-6` (mandatory, `v0.1.0`): `tyr` MUST use `rustls` with the `aws-lc-rs` provider.

Rule: prefer the provider that builds for the Linux and macOS release targets without a C
toolchain beyond what the dev shell already has; if both do, take the `rustls` default. The
dev shell provides the Rust toolchain from `rust-overlay` and the standard `mkShell` C
compiler, and nothing else for building native code. The `aws-lc-rs` README says non-FIPS
builds (the default) never need CMake and need a C or C++ compiler only
([README][awslc-readme]). `ring` also needs only a C compiler. Both therefore build with what
the dev shell has, so the `rustls` default applies; the [rustls README][rustls-readme] says
the `aws-lc-rs` provider is the default and the one the team recommends. The FIPS feature of
`aws-lc-rs` MUST NOT be enabled, because it needs CMake and Go. The release workflow checks this
per target: no `aws-lc-fips-sys`, no `ring`, no `fips` feature, and no CMake or Go on the `PATH`.

## 9. Transport

- `TM-NET-1` (mandatory, `v0.1.0`): HTTPS with full certificate and host name validation MUST
  be used for every server connection.
- `TM-NET-2` (mandatory, `v0.1.0`): Plain `http://` MUST be accepted only for loopback
  addresses (`localhost`, `127.0.0.1`, `::1`).
- `TM-NET-3` (mandatory, `v0.1.0`): There MUST NOT be an option to skip certificate validation.
- `TM-NET-4` (mandatory, `v0.1.0`): A private CA MUST be supported only through an explicit
  extra CA file.
- `TM-NET-5` (mandatory, `v0.1.0`): A redirect that leaves the configured origin, or goes from
  `https` to `http`, MUST be refused.
- `TM-NET-6` (mandatory, `v0.1.0`): The trust roots MUST be the bundled `webpki-roots`, plus the
  extra CA file when configured. The pin MUST be at least 1.0.10 (see the allowlist).

Reason for the trust roots, from the [`rustls` documentation][rustls-docs] and the
[`webpki-roots` README][webpki-roots-readme]: `webpki-roots` carries Mozilla's root store for
use with `rustls`, so behaviour is the same on Linux and macOS and does not depend on the
state of a system store that a same-user process may be able to change. The alternative, the
OS store through [`rustls-platform-verifier`][platform-verifier], would follow OS updates
faster; it was not chosen because `TM-NET-4` already defines the one route for a private CA,
and a second one would widen what a local change can trust. The cost is staleness: the
`webpki-roots` README warns that the crate suits applications that can be recompiled and
redeployed at once, and [RUSTSEC-2026-0381][ra-roots] shows a root being removed after the
fact. `TM-REL-2` covers the response.

### Risks of the write commands (#132)

These are accepted and documented, not closed; they add no requirement and no row of the table.

- **A concurrent edit is not always refused.** The server refuses a stale update only when the
  stored revision is 2 seconds or more newer than the one the update names
  (`bitwarden-contracts.md` section 21.6). An edit made within 2 seconds of another client's write
  to the same item overwrites it. The cache that `tyr` edits from may also lag the server; a stale
  update outside the window is refused (`write_rejected`, exit 20).
- **An unknown outcome on a create can duplicate.** A write that was sent and got no usable answer
  may have been applied; a repeated create makes a second item (`bitwarden-contracts.md` section
  21.9). `tyr` does not retry and does not sync then (`outcome_unknown`, exit 21): the person
  checks first.
- **A purge by ID needs no key.** `item delete --permanent <id>` of an item in the cache decrypts
  nothing, so a process of the user that can read the session file can purge, as it can already
  sync (`TM-ACTOR-5`).
- **`encrypt-compare`** tells a same-user process whether a value equals the plaintext of a
  cipherstring it holds; it can already read that plaintext with `decrypt` (`ipc-contract.md`
  section 8).

### Server scope of writes

The commands of `v0.3.0` that change the vault on the server are specified and tested on the
pinned Vaultwarden only. bitwarden.com cannot be reached today (`bitwarden-contracts.md` section
20.2), so nothing here is claimed for it, and a guard by server origin is decided before sign-in
there ships (#111). This adds no requirement and no row of the protection table.

## 10. Pre-1.0 releases and the protection table

- `TM-REL-1` (mandatory, `v0.1.0`): The protection table below MUST list one row per protection
  with its ID, tier and the version that delivers it, or `not yet`.
- `TM-REL-2` (mandatory, `v0.1.0`): A PR that adds, removes or weakens a protection MUST update
  the table in the same PR.
- `TM-REL-3` (mandatory, `v0.1.0`): Every pre-1.0 release MUST copy the `not yet` rows into its
  release notes under the fixed heading **Security status**.
- `TM-REL-4` (mandatory, `v0.1.0`): The README MUST state that `tyr` is pre-1.0 and has had no
  security audit.
- `TM-REL-5` (mandatory, `v0.1.0`): Release archives MUST be built by the release workflow from
  the tagged commit and MUST carry SHA-256 checksums and a build provenance attestation that the
  workflow verified before publishing (`docs/release.md`).
- `TM-REL-6` (mandatory, `v0.1.0`): Release tags (`v*`) MUST NOT be movable or deletable; a bad
  tag is fixed by the next patch version.

This spike records these as requirements only. It does not edit `README.md` or `CHANGELOG.md`.
The release issue under #4 takes `TM-REL-3` and `TM-REL-4` as acceptance lines.

### Protection table

| ID | Protection | Tier | Platform | Delivered |
| :-- | :-- | :-- | :-- | :-- |
| `TM-ACTOR-8` | Pinentry only from the configured absolute path, checked before every start, no fallback | mandatory | Linux, macOS | `v0.2.0` |
| `TM-ASSET-2` | Device identifier is random and local | mandatory | all | `v0.1.0` |
| `TM-MEM-1` | Agent keeps the user key only | mandatory | all | `v0.1.0` |
| `TM-MEM-2` | Idle timeout zeroizes the user key (15 minutes) | mandatory | all | `v0.1.0` |
| `TM-MEM-3` | Lock zeroizes key and decrypted values | mandatory | all | `v0.1.0` |
| `TM-MEM-4` | Logout deletes token file and cache | mandatory | all | `v0.1.0` |
| `TM-MEM-5` | Exit zeroizes like lock | mandatory | all | `v0.1.0` |
| `TM-MEM-6` | Core dumps disabled; refuse to start otherwise | mandatory | Linux, macOS | `v0.1.0` |
| `TM-MEM-7` | Non-dumpable and no debugger attach; refuse to start otherwise | mandatory | Linux, macOS (tested on macOS 26.7.3, see section 4) | `v0.1.0` |
| `TM-MEM-8` | Secret types zeroize on drop, no exposing traits | mandatory | all | `v0.1.0` |
| `TM-MEM-9` | `mlock` on key pages | best-effort | Linux, macOS | `v0.1.0` |
| `TM-MEM-10` | `MADV_DONTDUMP` on key pages | best-effort | Linux (absent on macOS) | `v0.1.0` |
| `TM-MEM-11` | CLI disables core dumps and obeys the type rule | mandatory | Linux, macOS | `v0.1.0` |
| `TM-MEM-12` | Master password buffers, item plaintext of `encrypt` and generated values zeroized on both ends (widened in `v0.3.0`) | mandatory | all | `v0.1.0`, widened `v0.3.0` |
| `TM-DISK-1` | Cache is the server's cipher objects, unchanged (per cipher object since `v0.3.0`) | mandatory | all | `v0.1.0`, changed `v0.3.0` |
| `TM-DISK-2` | No decrypted field on disk | mandatory | all | `v0.1.0` |
| `TM-DISK-3` | Closed list of plaintext metadata, now with the user id and the plaintext fields of the cipher objects | mandatory | all | `v0.1.0`, restated `v0.3.0` |
| `TM-DISK-4` | Refresh token in state file; access token never on disk | mandatory | all | `v0.1.0` |
| `TM-DISK-5` | Files `0600` in a `0700` directory | mandatory | all | `v0.1.0` |
| `TM-DISK-6` | Atomic writes | mandatory | all | `v0.1.0` |
| `TM-DISK-7` | Refuse foreign or group- or world-readable files | mandatory | all | `v0.1.0` |
| `TM-DISK-8` | OS keyring for the refresh token | best-effort | Linux, macOS | `not yet` |
| `TM-DISK-9` | Agent shift keeps the disk, leak and network rules | mandatory | all | `v0.4.0` |
| `TM-DISK-10` | Refuse an unsafe configuration file or directory | mandatory | all | `v0.2.0` |
| `TM-DISK-11` | State lock: one exclusive advisory lock for the commands that change the account's state or give a key to the agent, bounded wait, `state_busy` | mandatory | all | `v0.3.0` |
| `TM-SOCK-1` | Socket directory `0700`, user-owned, no symlink | mandatory | Linux, macOS | `v0.1.0` |
| `TM-SOCK-2` | Socket file `0600` under restrictive umask | mandatory | Linux, macOS | `v0.1.0` |
| `TM-SOCK-3` | Peer UID check on every connection | mandatory | Linux, macOS | `v0.1.0` |
| `TM-SOCK-4` | No abstract-namespace socket | mandatory | Linux | `v0.1.0` |
| `TM-SOCK-5` | Stale socket removal only after ownership check | mandatory | Linux, macOS | `v0.1.0` |
| `TM-SOCK-6` | Directory rule holds for fallback and override | mandatory | Linux, macOS | `v0.1.0` |
| `TM-SOCK-7` | Master password on the socket covered by `TM-MEM-12` | mandatory | all | `v0.1.0` |
| `TM-SOCK-9` | CLI checks the socket directory and file before connecting | mandatory | Linux, macOS | `v0.1.0` |
| `TM-LEAK-1` | No SECRET in logs, errors, panics, `Debug` | mandatory | all | `v0.1.0` |
| `TM-LEAK-2` | PRIVATE only in debug logs | mandatory | all | `v0.1.0` |
| `TM-LEAK-3` | Unclassified data is SECRET | mandatory | all | `v0.1.0` |
| `TM-LEAK-4` | No secret in argv or environment; from `v0.3.0` no item secret either | mandatory | all | `v0.1.0`, widened `v0.3.0` |
| `TM-LEAK-5` | No secret to child processes through argv or environment | mandatory | all | `v0.1.0` |
| `TM-LEAK-6` | Decrypted values only on stdout of printing commands | mandatory | all | `v0.1.0` |
| `TM-LEAK-7` | Synthetic fixtures only | mandatory | all | `v0.1.0` |
| `TM-NET-1` | HTTPS with full validation | mandatory | all | `v0.1.0` |
| `TM-NET-2` | Plain HTTP for loopback only | mandatory | all | `v0.1.0` |
| `TM-NET-3` | No option to skip validation | mandatory | all | `v0.1.0` |
| `TM-NET-4` | Private CA only through an extra CA file | mandatory | all | `v0.1.0` |
| `TM-NET-5` | Cross-origin and downgrade redirects refused | mandatory | all | `v0.1.0` |
| `TM-NET-6` | Bundled `webpki-roots` trust roots | mandatory | all | `v0.1.0` |
| `TM-CRYPTO-1` | Closed allowlist of crypto crates | mandatory | all | `v0.1.0` |
| `TM-CRYPTO-2` | Primitives from RustCrypto, plus `subtle` and `getrandom` | mandatory | all | `v0.1.0` |
| `TM-CRYPTO-3` | Primitives called only from `tyr-crypto` (AES-256-GCM of blob ciphers included from `v0.3.0`) | mandatory | all | `v0.1.0` |
| `TM-CRYPTO-4` | RSA, organisation and SSH signature crates unvetted, not used | mandatory | all | `v0.1.0` |
| `TM-CRYPTO-5` | Pins on the current major or minor | mandatory | all | `v0.1.0` |
| `TM-CRYPTO-6` | `rustls` with the `aws-lc-rs` provider, no `ring` | mandatory | all | `v0.1.0` |
| `TM-REL-5` | Release archives built by the release workflow, with SHA-256 checksums and verified build provenance | mandatory | all | `v0.1.0` |
| `TM-REL-6` | Release tags cannot be moved or deleted | mandatory | all | `v0.1.0` |
| `TM-SSH-1` to `TM-SSH-4` | SSH agent constraints (section 11) | mandatory | Linux, macOS | `not yet` |

### Platform status

`TM-MEM-13`: the protections of section 4 on each platform, as the code does them.

| ID | Linux | macOS |
| :-- | :-- | :-- |
| `TM-MEM-6` | enforced | enforced |
| `TM-MEM-7` | enforced | enforced (`PT_DENY_ATTACH` tested, see section 4) |
| `TM-MEM-9` | best-effort: `mlock` can fail under `RLIMIT_MEMLOCK` | best-effort: `mlock` can fail under `RLIMIT_MEMLOCK` |
| `TM-MEM-10` | best-effort: `madvise` can fail | absent: macOS has no `MADV_DONTDUMP` |
| `TM-MEM-11` | enforced | enforced |

Other platforms do not build (`tyr-hardening` fails to compile). The release issue (#41) copies
every cell that is not `enforced` under **Security status** in the release notes. The `info` line
the agent logs at start (section 4) states the run-time outcome of `TM-MEM-9` and `TM-MEM-10`.

## 11. Constraints for later milestones

### SSH agent (`v0.5.0`)

Recorded as constraints, not as a design. [`ssh-agent(1)`][ssh-agent] and
[`ssh-add(1)`][ssh-add] are the prior art for the stance on same-user processes and for the
confirmation option and forwarding.

- `TM-SSH-1` (mandatory, `v0.5.0`): The SSH agent socket MUST be separate from the `tyr` IPC
  socket and MUST meet the same permission and peer-UID rules (`TM-SOCK-1` to `TM-SOCK-6`).
- `TM-SSH-2` (mandatory, `v0.5.0`): Private keys MUST NOT be exported over the SSH agent socket
  and MUST NOT be written to disk. Only signatures leave the agent.
- `TM-SSH-3` (mandatory, `v0.5.0`): A locked vault MUST refuse to sign. The idle-timeout rule
  `TM-MEM-2` covers SSH keys.
- `TM-SSH-4` (mandatory, `v0.5.0`): Confirmation before signing MUST be available per key,
  because agent forwarding breaks the assumption that a same-user process is trusted. It MUST
  NOT be on by default.
- `TM-SSH-5` (mandatory, `v0.5.0`): The `v0.5.0` epic MUST amend this threat model and vet its
  signature crates (`TM-CRYPTO-4`) before any code is written.

### Sync, tokens and cache in the agent (`v0.4.0`)

In `v0.1.0` the agent runs the key derivation, unwraps and holds the user key and decrypts,
with no network and no disk; the CLI does login, tokens, sync and cache (#5). In `v0.4.0`
sync, tokens and cache move into the agent (epic #1).

- `TM-DISK-9` (mandatory, `v0.4.0`): When they move, `TM-DISK-1` to `TM-DISK-7`, `TM-LEAK-*`
  and `TM-NET-*` apply to the agent, and this threat model MUST be amended before the move.
  The memory rules for tokens (`TM-ASSET-1`) then bind the agent too.

### OS keyring

`TM-DISK-8` records the OS keyring for the refresh token as a constraint with milestone `not
yet`. It is out of scope for `v0.1.0`. Clipboard handling and Windows are also out of scope.

## 12. What other documents own

| Topic | Owner |
| :-- | :-- |
| KDF floor, MAC before decrypt, unauthenticated cipherstring types, unknown encryption or KDF types, known-answer vectors | #15 (`bitwarden-contracts.md`) and #2 sub-issue B |
| Socket path, framing, request set, agent start and discovery, which side decrypts | #5 |
| Command names, flags, the prompting channel among the allowed ones, exit codes, the idle timeout setting's name | #7 |
| Crate names and boundaries, `arch-lint` rules | #14 |
| `cargo-deny` configuration | #3 |
| `README.md`, `CHANGELOG.md`, `AGENTS.md`, the release workflow | #10 and the release issue under #4 |

The protocol rules above are not restated here; see
`docs/architecture/bitwarden-contracts.md`, which #15 adds. This document does not
define a socket path, a message format, a command name, a flag or an exit code.

## 13. References

All links were read on 2026-12-12, except where a version is given.

- [RFC 2119][rfc2119], [RFC 8174][rfc8174], [RFC 6238][rfc6238]
- Linux man pages: [`prctl(2)`][man-prctl], [`setrlimit(2)`][man-setrlimit],
  [`mlock(2)`][man-mlock], [`madvise(2)`][man-madvise], [`unix(7)`][man-unix],
  [`core(5)`][man-core], [`proc(5)`][man-proc]
- macOS and BSD man pages: [`getpeereid(3)`][man-getpeereid],
  [`ptrace(2)`][man-ptrace-macos] (a mirror of the Apple man pages), and
  [`ptrace(2)` on FreeBSD](https://man.freebsd.org/cgi/man.cgi?query=ptrace&sektion=2).
  `setrlimit(2)` and `mlock(2)` on macOS:
  [setrlimit](https://keith.github.io/xcode-man-pages/setrlimit.2.html),
  [mlock](https://keith.github.io/xcode-man-pages/mlock.2.html)
- [XDG Base Directory Specification][xdg]
- [crates.io][cratesio] and each crate's repository, linked in the allowlist; the
  [RustSec advisory database][rustsec]
- [`rustls` documentation][rustls-docs], [`rustls` README][rustls-readme],
  [`webpki-roots` README][webpki-roots-readme], [`aws-lc-rs` README][awslc-readme]
- [`ssh-agent(1)`][ssh-agent], [`ssh-add(1)`][ssh-add]
- Issues in `jaoppb/tyr`: epic #1, #2, #3, #4, #5, #7, #14, #15

[rfc2119]: https://www.rfc-editor.org/rfc/rfc2119
[rfc8174]: https://www.rfc-editor.org/rfc/rfc8174
[rfc6238]: https://www.rfc-editor.org/rfc/rfc6238
[man-prctl]: https://man7.org/linux/man-pages/man2/prctl.2.html
[man-setrlimit]: https://man7.org/linux/man-pages/man2/setrlimit.2.html
[man-mlock]: https://man7.org/linux/man-pages/man2/mlock.2.html
[man-madvise]: https://man7.org/linux/man-pages/man2/madvise.2.html
[man-unix]: https://man7.org/linux/man-pages/man7/unix.7.html
[man-core]: https://man7.org/linux/man-pages/man5/core.5.html
[man-proc]: https://man7.org/linux/man-pages/man5/proc.5.html
[man-getpeereid]: https://keith.github.io/xcode-man-pages/getpeereid.3.html
[man-ptrace-macos]: https://keith.github.io/xcode-man-pages/ptrace.2.html
[xdg]: https://specifications.freedesktop.org/basedir-spec/latest/
[cratesio]: https://crates.io/
[rustsec]: https://rustsec.org/
[rc-ph]: https://github.com/RustCrypto/password-hashes
[rc-kdf]: https://github.com/RustCrypto/KDFs
[rc-bc]: https://github.com/RustCrypto/block-ciphers
[rc-bm]: https://github.com/RustCrypto/block-modes
[rc-macs]: https://github.com/RustCrypto/MACs
[rc-hashes]: https://github.com/RustCrypto/hashes
[rc-utils]: https://github.com/RustCrypto/utils
[subtle]: https://github.com/dalek-cryptography/subtle
[getrandom]: https://github.com/rust-random/getrandom
[ncc]: https://web.archive.org/web/20240108154854/https://research.nccgroup.com/wp-content/uploads/2020/02/NCC_Group_MobileCoin_RustCrypto_AESGCM_ChaCha20Poly1305_Implementation_Review_2020-02-12_v1.0.pdf
[rc-aead]: https://github.com/RustCrypto/AEADs
[cure53]: https://github.com/rustls/rustls/blob/main/audit/TLS-01-report.pdf
[rustls-audit]: https://github.com/rustls/rustls/tree/main/audit
[ra-sha2]: https://rustsec.org/advisories/RUSTSEC-2021-0100.html
[ra-rustls]: https://rustsec.org/advisories/RUSTSEC-2026-0349.html
[ra-webpki]: https://rustsec.org/advisories/RUSTSEC-2026-0382.html
[ra-roots]: https://rustsec.org/advisories/RUSTSEC-2026-0381.html
[ra-ring]: https://rustsec.org/advisories/RUSTSEC-2025-0010.html
[awslc-readme]: https://github.com/aws/aws-lc-rs/blob/main/aws-lc-rs/README.md
[rustls-readme]: https://github.com/rustls/rustls/blob/main/README.md
[rustls-docs]: https://docs.rs/rustls/0.23.49/rustls/crypto/index.html
[webpki-roots-readme]: https://github.com/rustls/webpki-roots/blob/main/README.md
[platform-verifier]: https://github.com/rustls/rustls-platform-verifier
[ssh-agent]: https://man.openbsd.org/ssh-agent
[ssh-add]: https://man.openbsd.org/ssh-add
