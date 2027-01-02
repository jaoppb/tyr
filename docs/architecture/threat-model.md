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
| Master password | Memory of the CLI, which reads it, then of the agent: it crosses the socket on the sign-in and the unlock request | Zeroized by the CLI after sending and by the agent as soon as the user key is unwrapped |
| Master key, stretched master key, master password hash | Agent memory only; from `v0.4.0` the hash no longer crosses the socket | Zeroized as soon as the user key is unwrapped (the hash: as soon as the login request is sent) |
| TOTP code of the second factor | CLI memory on its way to the agent, then agent memory | Zeroized by the CLI after sending and by the agent as soon as the token request is sent; never written to disk; never in argv or the environment |
| User key (64 bytes) | Agent memory only | Until lock, logout, agent exit, or idle timeout; none of them waits for the network or the disk (`TM-MEM-14`) |
| Decrypted field values | Agent memory for the one request that needs them; the socket, as the answer of a use-case request; CLI memory until they are printed | Zeroized by the agent when the request is answered and by the CLI after printing; never kept between requests (`TM-MEM-15`); never written to disk |
| Content-encryption key of a blob cipher, and its decrypted content (#152) | Agent memory only; the fields a command prints then go to the CLI as any decrypted value | Zeroized when the request is answered; never written to disk, and the cache keeps the blob sealed. A blob's TOTP secret never leaves the agent |
| Item secrets typed for a write (password, TOTP secret, notes) and generated values | CLI memory on their way to the agent (a write request) or to stdout; agent memory until they are encrypted | Zeroized after sending or printing, and by the agent after encrypting; never written to disk; never in argv or the environment |
| TOTP seeds | Agent memory; a seed typed for a write is also in the CLI's memory on its way to the agent | Zeroized after use (the typed one: after sending); never written to disk; a stored seed is never decrypted for, or sent to, the CLI |
| TOTP codes of an item | Agent memory, the socket, CLI memory | Zeroized after use; never written to disk |
| SSH private key (of an item, generated or being imported), from `v0.6.0` | Agent memory; CLI memory while an imported file passes through it, or while it is printed as a password is (`TM-SSH-6`) | Zeroized when the request is answered and by the CLI after sending or printing; never written to disk by `tyr`; never sent over an SSH socket |
| Passphrase of an imported key file, from `v0.6.0` | CLI or pinentry memory on its way to the agent, then agent memory | Used once and zeroized; never written to disk; never in argv or the environment (`TM-SSH-7`) |
| Access token | Agent memory only. From `v0.4.0` it never exists in the CLI and never crosses the socket (`TM-SOCK-10`) | Until a refresh replaces it, it expires, logout, a rejected refresh token, or agent exit. It survives lock and the idle timeout: a locked agent holds one (D5 of #44) |
| Refresh token | Disk, in a `tyr`-owned state file, and agent memory while a session exists. It never exists in the CLI and never crosses the socket | On disk until logout. The copy in memory survives lock and the idle timeout and is dropped at logout and at agent exit |
| Cached vault, with the user id | Disk: the server's own cipher objects, unchanged, and the user's UUID. From `v0.4.0` also agent memory: the same objects, parsed once and held (`state-store.md`), ciphertext only | Until logout. The copy in memory survives lock and the idle timeout and is dropped at logout and at agent exit |
| Device identifier | Disk; agent memory | Kept across logout |

**Profiles (#66, M1 to M11).** Every row above is per profile: an agent holds up to 8 profiles
(`default` and named ones), each with its own master-key material in flight, user key, tokens,
cached vault and device identifier, locked, unlocked and signed out on its own. A command names one
profile and never reads or changes another. The lifetimes are the same, per profile; `lock --all`
and `auth logout --all` end every one. The state files of a named profile are in its own directory
(`local-state.md` section 2.1), under the same rules as the default one.

- `TM-ASSET-1` (mandatory, `v0.1.0`): The assets above MUST live only where the table allows
  and MUST NOT outlive the lifetime in the table.
- `TM-ASSET-2` (mandatory, `v0.1.0`): The device identifier MUST be a random UUID generated
  locally on first use. It MUST NOT be derived from hardware and MUST NOT be taken from `rbw`.
  It is not a secret and is classed PRIVATE (section 7).

## 3. Trust boundaries and attackers

### Boundaries

- **Terminal or pinentry:** where the user types the master password and where decrypted values
  are printed. `tyr` trusts it. Only the CLI stands at it.
- **Agent socket:** the local channel between the CLI and the agent (section 6).
- **Local disk:** everything `tyr` persists (section 5). From `v0.4.0` only the agent opens the
  state directory; the configuration file is read by both (`TM-DISK-10`).
- **Network and server:** everything past the TLS connection (section 9). From `v0.4.0` only the
  agent stands at it: the CLI makes no request.

### Attackers

| Attacker | In scope | What `tyr` promises |
| :-- | :-- | :-- |
| Network attacker (passive or active) | Yes | Cannot read or alter traffic (see section 9) |
| Another local user (not root) | Yes | Cannot connect to the agent, cannot read `tyr` files or the socket |
| Someone who obtains the disk, a backup, or a core file | Yes | Gets the refresh token, metadata and the encrypted vault; no key and no decrypted value. What remains is an offline guessing attack on the master password, bounded by the KDF floor owned by #15 (section 12) |
| The server | Partly | It sees ciphertext and metadata. Rules against a malicious server (downgrade, unauthenticated types) are #15's. From `v0.4.0` its answers are parsed in the process that holds the user key; what bounds that is "The agent at the network" below |
| A process running as the same user | **No** | No guarantee. It can ask the agent for whatever the CLI can ask (section 6). Hardening is applied anyway as defence in depth, with no claim attached. Same stance as `ssh-agent` and `gpg-agent` |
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
  are out of scope under `TM-ACTOR-5` and `TM-ACTOR-7`. From `v0.6.0` the key may name one
  program for a terminal and one for a display (`pinentry.program.tty` and `.gui`), each under
  this rule with no fallback between them, and a worker starts it under the same checks for a
  request on an SSH socket (`TM-SSH-4`).

### The agent at the network, the disk and the configuration file (`v0.4.0`)

Until `v0.3.0` the process that held the user key had no network and no disk, and the process
that talked to the server and parsed its answers held no key. From `v0.4.0` (#44, #191) they are
one process: the agent holds the user key, talks to the server, parses its answers, reads and
writes the state directory and reads a file the user edits. Its attack surface grows by all of
that at once. This section says what the move adds for each attacker, what bounds it, and what
is accepted.

**"Locked" means no key, not no traffic.** A locked agent holds no user key and no decrypted
value. It still holds the access token and the refresh token, keeps the cache in memory, runs the
background sync and holds the notification connection (D5 of #44). Only a logout or a rejected
refresh token stops them.

| Attacker | What the move adds | What bounds it |
| :-- | :-- | :-- |
| A malicious or compromised server | Its answers (JSON, and the frames of the notification channel) are parsed in the process that holds the user key, also while nobody runs a command. It can answer slowly or never, send oversized or malformed bodies, push notifications without end, and learns that the machine is on for as long as the agent runs, locked or not | `TM-NET-7` (every answer bounded in size and in time), `TM-NET-8` (a notification is trusted for nothing but scheduling one sync, and syncs have a minimum gap), `TM-MEM-14` (it can delay a sync, never a lock), the parsing rules of section 8, and `TM-NET-5` (it cannot send the agent to another origin). No value from the server names a program, a file path or a host to contact. It can still serve a stale or rolled-back vault or refuse service, as before |
| A network attacker | The TLS stack (`rustls`, and the C code of `aws-lc-rs`) now runs in the process that holds the user key, on connections that are open for long and are made without a command | `TM-NET-1` to `TM-NET-6`, unchanged and enforced in one crate (`tyr-api`). The notification channel obeys them too. A passive observer sees when the agent syncs |
| Another local user | Nothing. The files and the socket are as before; the agent is now the process that enforces `TM-DISK-5`, `TM-DISK-7` and `TM-DISK-10` | `TM-ACTOR-2`, `TM-DISK-5`, `TM-DISK-7`, `TM-DISK-10`, `TM-SOCK-1` to `TM-SOCK-6` |
| Someone with the disk, a backup or a core file | Nothing on disk changes. The tokens and the cache now stay for days in the memory of a process, not for the length of a command | `TM-MEM-6` and `TM-MEM-7` already keep the agent out of core files, which the CLI had only by `TM-MEM-6`. Swap: see the accepted risks |
| A process running as the same user | It can make the agent use the network and change the server, where before it had to read the state files and speak HTTP itself. It can edit `config.toml` | Out of scope (`TM-ACTOR-5`). Section 6 says what it can ask. The `agent` table holds no program, path or host (`TM-DISK-10`) |

**Hardening this leans on.** The agent is non-dumpable and refuses a debugger (`TM-MEM-6`,
`TM-MEM-7`); the key pages are locked and kept out of dumps where the platform allows
(`TM-MEM-9`, `TM-MEM-10`); every secret type zeroizes on drop (`TM-MEM-8`); `unsafe` is forbidden
outside `tyr-hardening` (`crate-layout.md` section 6); the crypto and TLS crates are a closed
allowlist whose dependents `cargo deny` gates (`TM-CRYPTO-1`); the agent starts no child process
but its own workers (`TM-LEAK-5`; from `v0.6.0` a worker also starts the pinentry); and the crates
that touch the key parse no JSON (`crate-layout.md` section 4).

**Accepted risks.** They are recorded, not closed.

- **No privilege separation.** There is no separate process, and no sandbox (seccomp, Landlock,
  a macOS sandbox profile), around the code that talks to the network and parses server answers.
  A memory-safety bug in the TLS stack or in a parser would be a bug in the process that holds
  the user key. What stands against it is safe Rust, the bounds of `TM-NET-7` and the allowlist;
  the C code of `aws-lc-rs` is the part safe Rust does not cover.
- **Tokens outside the key pages.** The access token and the refresh token live in agent memory
  for days and are not on the locked pages of `TM-MEM-9`, so they can reach swap. The refresh
  token is on disk already (`TM-DISK-4`), so someone who obtains the disk gains nothing new from
  it; the access token is short-lived.
- **A screen-lock hook that runs plain `tyr vault lock` locks `default` only**: with several
  profiles the hook must say `--all`.
- **A locked agent is on the network.** A person who locks the vault has not stopped the traffic,
  and the server keeps seeing the device. Stopping it takes `tyr auth logout`, the switches of
  the `agent` table (`cli-surface.md` section 13, #192), or stopping the agent.
- **A panic in the handling of a server answer** fails that request or that background run only;
  the agent keeps serving, and `TM-MEM-14` holds.

### The supervisor and the workers (`v0.5.0`)

Designed in #237 (`ipc-contract.md` section 11), after the decision of
[`agent-per-account.md`](agent-per-account.md). From `v0.5.0` the agent is a **supervisor** on the
public socket and one **worker** per profile: what the section above says of "the agent" and its
one process holds of each worker, for its own account. Until `v0.4.0` one process held every
profile.

| | Supervisor (`tyr-agent`) | Worker (`tyr-agent-worker`) |
| :-- | :-- | :-- |
| Holds | the public socket, the private listeners' paths, the state `lock`, the secrets of a request or an answer in transit | one user key, one token pair, one cache, its server connections, one profile's files |
| Never holds | a key, a token, a cache; it links no network, TLS or HTTP crate and no `tyr-api` | anything of another profile |

What a bug in the worker that talks to account A's server reaches (`agent-per-account.md`
section 3):

| The bug | Reaches of account B |
| :-- | :-- |
| Discloses memory | Nothing: B's user key, tokens and cache are in another process |
| Runs code | Not B's user key in memory. It does reach B's refresh token and encrypted cache on disk (same user), B's decrypted items while B is unlocked (over the public socket, `TM-ACTOR-6`) and, with a socket put in place, B's next master password |

**Accepted risks of the split.** They are recorded, not closed.

- **It is not a boundary without a sandbox.** Every process runs as the same user
  (`TM-ACTOR-5`). The non-dumpable process (`TM-MEM-7`) keeps one worker's memory from another;
  the files and the sockets it does not. There is still no privilege separation between the
  network code and the key of one account.
- **The supervisor holds master passwords in transit**, with TOTP codes, item secrets and
  decrypted answers: one more process holds them (`TM-MEM-12`, `TM-SOCK-7`). Its relay is new code
  in the path of every master password, so it stays small and parses no secret field. It has no
  network and no TLS, so the bug class the split is for does not reach it.
- **A private socket is reachable by a process of the same user**, past the supervisor, which can
  ask the worker whatever the CLI can ask of that profile. It gains nothing it does not have on
  the public socket (`TM-ACTOR-5`): a worker answers for its own profile only. A variant without
  paths is the spike #259.
- **On macOS a hung worker can outlive a supervisor that was killed**, with its user key. On Linux
  the parent-death signal covers it.
- **A slow worker can be killed by a lock** on a badly overloaded machine (the bound is 1 second),
  which abandons its sync or write in flight; a write then reports `outcome_unknown`.

## 4. Memory

Whether decryption runs in the CLI or in the agent was #5's decision: the agent. The requirements
below are written so they hold either way: where a rule names the agent, it applies to whichever process
holds the user key.

### Retention and lifetime

- `TM-MEM-1` (mandatory, `v0.1.0`): The agent MUST keep the user key only. It MUST NOT keep the
  master password, the master key, the stretched master key or the master password hash.
  Unlocking again MUST need the master password. "Only" is about the key hierarchy: from `v0.4.0`
  the agent also holds the tokens and the ciphertext cache, which are not keys (section 2).
- `TM-MEM-2` (mandatory, `v0.1.0`): The agent MUST zeroize the user key after an idle period
  that restarts on each successful use. The default is **15 minutes**. The setting's name and
  where it is configured belong to #5 and #7.
- `TM-MEM-3` (mandatory, `v0.1.0`): **Lock** MUST zeroize the user key and every decrypted
  value the agent holds. Tokens and the ciphertext cache stay, so unlock needs only the master
  password. From `v0.4.0` they stay in the agent's memory as well as on disk, and the background
  sync and the notification connection go on while it is locked (D5 of #44).
- `TM-MEM-4` (mandatory, `v0.1.0`): **Logout** MUST lock, then delete the refresh token file
  and the cached vault, and drop the access token. It MUST keep the server URL, the email and
  the device identifier. Deletion is `unlink`. No secure erase is promised on SSDs or
  copy-on-write filesystems, and a deleted file may remain recoverable there. From `v0.4.0` the
  agent does all of it: it also stops the background sync, closes the notification connection and
  drops its copies in memory of both tokens and of the cache. The order is `local-state.md`'s
  (#193).
- `TM-MEM-5` (mandatory, `v0.1.0`): **Agent exit**, normal or through a handled signal, MUST
  zeroize the same material as lock. From `v0.4.0` the tokens in memory are zeroized then too;
  the refresh token file and the cache stay on disk, so the next agent starts locked with a
  session.
  From `v0.5.0` it binds each worker, which also exits, zeroizing, when the supervisor is gone (the
  lifeline, `ipc-contract.md` section 11.4; on Linux `SIGKILL` at the parent's death), and the
  supervisor for the buffers it holds.
- `TM-MEM-12` (mandatory, `v0.1.0`, widened in `v0.3.0` and `v0.4.0`): The master password crosses
  the agent socket on requests that carry it. The agent MUST zeroize it after use, and the CLI MUST
  zeroize its own buffer of it after sending. All other secrets the CLI handles briefly (a printed
  value, a token) follow the same rule. From `v0.3.0` that covers item plaintext on both ends: the
  values of an `encrypt` request (a password, a TOTP secret typed for a write, notes) are zeroized
  by the CLI after sending and by the agent after use, and a value generated by `tyr password
  generate` is zeroized by the CLI after printing. A TOTP secret typed for a write is the one case
  where a seed is in the CLI's memory (D15): the CLI sends it, zeroizes it, and never parses it; the
  agent parses it (`bitwarden-contracts.md` section 18) before it encrypts it. A stored seed is
  still never decrypted for, or sent to, the CLI. Such a value crosses the socket as base64 of its
  bytes, never as a plain JSON string, so that no ordinary string type holds it. **`--stdin-json` is
  the weaker path** (#132): the document is read into a zeroizing buffer and each secret string is
  copied out into a zeroizing value, but the JSON parser makes intermediate copies that `tyr` cannot
  zeroize. That guarantee is best effort for that path; the line flags are the path with the full
  one, and `cli-surface.md` section 3.19 says so to the user. From `v0.4.0` the rule covers every
  secret of a use-case request and of its answer: the master password of a sign-in and of an unlock,
  the TOTP code of the second factor, the item secrets of a write (which take the place of the
  `encrypt` request when it leaves the socket), and every decrypted value an answer carries. Each is
  base64 on the wire and zeroized on both ends, the line buffers included.
  From `v0.5.0` "the agent" here is both processes: the supervisor reads each line into a zeroizing
  buffer, forwards it unchanged, keeps none of it after, and parses no secret field.
- `TM-MEM-14` (mandatory, `v0.4.0`): **Lock, the idle timeout and agent exit MUST zeroize the
  user key without waiting for a network or a disk operation**, and MUST NOT be queued behind one.
  Whatever serialises the operations that change the account's state (`TM-DISK-11`) MUST NOT be
  taken by lock or by the idle timer, and the key is never held locked across a network or a
  disk call. A use case in flight asks for the key at each use; after a lock its next key
  operation fails as locked. A request that was already sent to the server may still complete,
  and its outcome is reported as `cli-surface.md` says. A server that never answers can therefore
  delay a sync or a write, never a lock.
  From `v0.5.0` it binds the supervisor and the workers: the supervisor sends `lock` to every worker
  at once and waits on none to reach another, kills with `SIGKILL` one that has not answered within
  1 second (a dead process holds no key), and never takes the turn at the KDF; its exit does not
  wait for a worker.
- `TM-MEM-15` (mandatory, `v0.4.0`): **The agent MUST NOT keep a decrypted value after the
  request it was decrypted for is answered.** Between requests it holds the user key, the tokens
  and ciphertext only. There is no decrypted index of names, usernames or URIs, unlocked or not;
  one would need an amendment here first.

### Hardening tiers

- `TM-MEM-6` (mandatory, `v0.1.0`, Linux and macOS): The agent MUST disable core dumps by
  setting `RLIMIT_CORE` to 0. If it cannot, it MUST refuse to start.
- `TM-MEM-7` (mandatory, `v0.1.0`, Linux and macOS): The agent MUST make its process
  non-dumpable and deny debugger attach: `PR_SET_DUMPABLE` set to 0 on Linux, `PT_DENY_ATTACH`
  on macOS. If it cannot, it MUST refuse to start.
  From `v0.5.0`, `TM-MEM-6` and `TM-MEM-7` bind the supervisor and every worker, each for itself.
- `TM-MEM-8` (mandatory, `v0.1.0`): Every type that holds a SECRET MUST zeroize on drop and
  MUST NOT implement `Clone`, `Debug`, `Display` or any serialization that exposes the value.
- `TM-MEM-9` (best-effort, `v0.1.0`, Linux and macOS): The agent SHOULD `mlock` the pages that
  hold key material, against swap. On failure it MUST warn once and continue.
- `TM-MEM-10` (best-effort, `v0.1.0`, Linux): The agent SHOULD mark the pages that hold key
  material with `MADV_DONTDUMP`. On failure it MUST warn once and continue.
  From `v0.5.0`, `TM-MEM-9` and `TM-MEM-10` bind the workers only: the supervisor has no key page.
- `TM-MEM-11` (mandatory, `v0.1.0`): The CLI process handles secrets briefly. It MUST obey
  `TM-MEM-6` and `TM-MEM-8` too; it MUST disable core dumps.
- `TM-MEM-13` (mandatory, `v0.1.0`): A release MUST be able to state which of the protections
  above are absent on each platform. The protection table (section 10) lists each with its tier
  and platform.

### Key pages

"The pages that hold key material" of `TM-MEM-9` and `TM-MEM-10` are the pages of the **resident
slot** of a worker: the `Keyring` value (it contains `Custody`, which contains the user key) in
`tyr-key-bridge`'s slot, whose address does not change while the worker runs. A worker protects it
once, at start, before it serves, while it is empty (`tyr-hardening`, `protect_pages`), and nothing
is ever unlocked. The range is the bytes of the value rounded out to whole pages, so other heap
data on those pages is locked and excluded from dumps as well. Each failure logs one `warn` line
and the worker continues; neither call is retried. A worker logs one `info` line when it starts,
`hardening: core_dumps=off inspection=denied mlock=<outcome> dontdump=<outcome>`, with
`profile=<name>` and with `applied`, `failed` or `unsupported` as the outcome: the run-time
counterpart of the platform table in section 10. The supervisor's line has no `mlock` and no
`dontdump` part, since it holds no key.

**Recorded limit.** Transient copies are neither locked nor marked: the stack and heap of the
unlock worker (the master password, the master key, the stretched key and the user key on its way
to the slot), the Argon2 memory, decrypted values and the IPC buffers. They live briefly and are
zeroized on drop (`TM-MEM-8`, `TM-MEM-12`). From `v0.4.0` the same holds for what lives long: the
tokens, the cache in memory (ciphertext) and the buffers of the HTTP client are not locked
(section 3, accepted risks). The copies of the access
token in the request headers that the HTTP library (`ureq`) and the WebSocket library
(`tungstenite`) hold are **not wiped**: `tyr` zeroizes the header value it builds, not theirs, and
those copies can stay in freed memory until it is reused. Core dumps are prevented for the whole
process by `TM-MEM-6` and `TM-MEM-7`; what remains is swap during that window. There is no secret
allocator, no `mlockall` and no raise of `RLIMIT_MEMLOCK`.

**`RLIMIT_MEMLOCK`** binds each process by itself. A slot is smaller than a page, so a worker
locks at most 2 pages. A test runs the agent with 8 profiles under 64 KiB, and with one under 0, on
`x86_64` Linux and on macOS; `aarch64` Linux is calculated, since no pull request job runs tests
there. Measured on `x86_64` Linux under 64 KiB: `VmLck` of 4 KiB in each worker and 0 in the
supervisor.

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
  read per field of a parsed item. From `v0.4.0` the agent also holds the cache in memory
  (`state-store.md`): the copy in memory is the same cipher objects and nothing derived from
  them, and it is written through, so that what a request reads is what the file holds.
- `TM-DISK-2` (mandatory, `v0.1.0`): No decrypted field MUST reach disk. That rules out a
  plaintext index of names or URIs, temporary files with decrypted content, and a decrypted
  export. From `v0.6.0` there are two exceptions and no other: the public export of `TM-DISK-12`,
  and the key fingerprints of the learned pairs of `TM-DISK-3`.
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
  **Learned pairs (`v0.6.0`).** The list also holds, in one state file per profile, which vault SSH
  key last signed for a server host key: a host key fingerprint and a vault key fingerprint per
  pair. The values are derived from the vault and from the servers used, and are stored in clear,
  so someone who obtains the disk learns which servers the person logs in to with which key; this
  is accepted. The file is class PRIVATE, is under `TM-DISK-5` to `TM-DISK-7`, is bounded (the
  oldest pairs are dropped), and is cleaned when the profile signs out and when a key is deleted.
  A pair is recorded only from a signature request on a connection with a verified binding
  (`TM-SSH-8`). `local-state.md` defines the file before it is written.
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
- `TM-DISK-10` (mandatory, from the release that adds the `config` noun, #48; binds the agent from
  `v0.4.0`): `tyr` MUST refuse to read its configuration file when the file or the `tyr` directory
  that holds it is not owned by the user or by root, or has a group or other write bit, or when the
  file is not a regular file. Symbolic links are followed and the target is checked (dotfile
  managers link the file). The rule protects integrity, not confidentiality: nobody else may choose
  what `tyr` reads, and a key may name a program to run (`TM-ACTOR-8`, #46). When a symbolic link is
  followed, for the `tyr` directory or for the file, the directory that holds the resolved target
  MUST also be owned by the user or by root with no group or other write bit, or be sticky (such as
  `/nix/store`, where others cannot remove or rename what they do not own): otherwise another user
  could swap the file and choose the program. Writing is stricter: `tyr config set` and `unset`
  refuse a symbolic link or any owner but the user, and write atomically as `TM-DISK-6`. The
  configuration file is user-authored, holds no secret, and is outside the closed list of
  `TM-DISK-3` (it is not state written by `tyr` about the account); `cli-surface.md` section 13
  defines it. **The agent and the file (`v0.4.0`, D7 of #44, #191).** `tyr-agent` reads the file
  once, at start, under this rule, and a changed value takes effect at the next start. It MUST use
  the `agent` table and, from the story of #66, the override tables `profile.<name>.agent` (M6), and
  it validates every one of them at start, also for a profile that is not signed in. It MUST NOT
  use, type-check or keep the `cli` or `pinentry` tables or any `profile.<name>.cli` table, and
  the code that knows their keys MUST NOT be linked into it (`crate-layout.md` section 5), so that
  the key which names a program does not reach the process that holds the user key. It MUST refuse
  to start when the file is unsafe by this rule, unreadable, too large, not UTF-8 or not TOML, or
  when a key of the `agent` table or of a `profile.<name>.agent` table has the wrong type or is out
  of bounds; there is no fallback to the defaults. A defect of the `cli`, `pinentry` or
  `profile.<name>.cli` tables does not stop it: the CLI reports that one on every command. An
  absent file is not an error. The `agent` table, and each `profile.<name>.agent` table, MUST hold
  durations and switches only: no key of it may name a program, a file path, a host or a URL. (From
  `v0.6.0` it MAY also hold the SSH selectors and restrictions: names of scopes and vault folders,
  folder ids, vault key fingerprints and server host key fingerprints. A fingerprint is not a
  host: the agent never connects to it and resolves no name from it. The rest of the sentence
  stands.) This
  replaces the rule of #48 that `tyr-agent` never reads the file and never links the crate that
  does; the source of the change is #191. `TM-ACTOR-8` and `TM-LEAK-5` are unchanged: the agent
  starts no child process but the supervisor's workers. **From `v0.6.0`** (#322), while
  `agent.ssh.enabled` is on, the agent also reads the `pinentry` table, so that a worker can ask
  for an unlock or a confirmation on an SSH socket: the program path reaches the process that
  holds the user key, and `TM-ACTOR-8` is what bounds it. A defect of that table still does not
  stop the agent. The sentence on the `agent` table stands: no key of it names a program.
  From `v0.5.0` "the agent" that reads the file is the supervisor, once, at start; a worker gets the
  resolved settings of its profile as arguments and opens no configuration file, and "starts no
  child process" reads as `TM-LEAK-5` does.
- `TM-DISK-11` (mandatory, `v0.3.0`, restated in `v0.4.0`): Three outcomes MUST hold whatever runs
  at the same time: a logout is never undone by a write, a sync or a token refresh in flight; two
  logins never overwrite each other; and an unlock, or a write, whose prompt spanned a logout and a
  login to another account hands over no key and sends nothing. The purpose is integrity, not
  confidentiality. In `v0.3.0` every command that changed `session.json`, `account.json` or
  `vault.json`, or gave a key to the agent, kept them by taking one exclusive advisory lock on the
  `lock` file of the state directory. From `v0.4.0` (#193) the CLI opens nothing in the state
  directory and takes no lock, and the agent MUST keep them, as `local-state.md` section 6 defines,
  inside `TM-MEM-14`. **The lock file**: the agent MUST take the exclusive lock on the `lock` file
  once, when it starts, hold it until it exits, and refuse to start when another process holds it,
  so that one agent owns a state directory and an older `tyr` cannot change it underneath. The file
  is mode `0600` under `TM-DISK-5` and `TM-DISK-7`, holds nothing, and is never deleted. **The
  queue**: syncs and writes of a profile MUST run one at a time, each across its requests to the
  server, and one that waited past the bound MUST fail having changed and sent nothing
  (`state_busy`). **The commit and the epoch**: every change of the account, the session, the
  tokens and the cache of a profile, in memory and on disk, MUST be made under one lock of that
  profile that is never held across a request to the server, a key derivation or a prompt, and only
  after checking that no login or logout of that profile happened since the operation began (the
  account epoch of a profile). A logout MUST advance the epoch before it deletes, and an unlock
  MUST put a key in the slot only under the epoch it began with. **The stamp**: a request that
  follows a prompt (an unlock, a write) MUST carry the account stamp of a profile that the CLI was
  given before the prompt, and the agent MUST refuse one whose stamp is stale or missing. **Who
  never waits**: `vault lock`, the idle timer, agent exit and the reads MUST NOT take or wait for
  any of these, and a login, a logout and an unlock MUST NOT wait for a request to the server that
  another operation is making. Until the last story of the move (#196) the agent takes the `lock`
  file per operation, with the bound, as a `v0.3.0` command does (`local-state.md` section 10).
  From `v0.5.0` the supervisor takes the `lock` file and holds it for its life, so "one agent owns a
  state directory" reads "one supervisor"; a worker takes none. The queue, the commit and the
  stamp live in the worker of the profile, and the profile table in the supervisor
  (`local-state.md` section 6).
- `TM-DISK-12` (mandatory, `v0.6.0`): The CLI MAY write decrypted SSH **public** keys, and files
  named after their items, into a directory the person names, and an `ssh_config` fragment. The
  agent writes none of these. No private key is ever written. These are the only decrypted values
  `tyr` writes to a file, and the CLI's first writes outside stdout and the configuration file.
  Item names are sanitised before they name a file, and `tyr` removes only files it wrote for keys
  that are gone; `cli-surface.md` defines the modes, the names and the deletion rule before the
  command ships.

The paths and the format of the state files are in `local-state.md`.

## 6. Agent socket

The path and the protocol are #5's. The requirements below are what #5's contract MUST satisfy,
for every path the agent can end up using, including a fallback directory and an override. From
`v0.4.0` the contract is protocol version 2 (#192).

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
- `TM-SOCK-7` (mandatory, `v0.1.0`, widened in `v0.4.0`): The master password crosses the socket
  on the requests that carry it (#5 decides which). They MUST be covered by `TM-MEM-12` on both
  ends. From `v0.4.0` those are the sign-in and the unlock request, and the same holds for the
  TOTP code of the second factor, the item secrets of a write and the decrypted values of an
  answer.
- `TM-SOCK-8` (mandatory, `v0.1.0`): root is out of scope under `TM-ACTOR-7`.
- `TM-SOCK-9` (mandatory, `v0.1.0`): The CLI MUST apply the directory rule of `TM-SOCK-1` and
  check that the socket file is a socket owned by the user before it connects, and MUST NOT
  connect otherwise. It treats the agent as unreachable and warns on stderr naming the
  directory. Otherwise a planted socket could collect the master password sent by `unlock`, and
  from `v0.4.0` the one sent by a sign-in, its TOTP code and the item secrets of a write.
  (From `v0.5.0`, `TM-SOCK-1` to `TM-SOCK-7` also cover the private sockets, `ipc-contract.md`
  section 11.2. The supervisor creates their directory, `0700`, and their files, `0600`, and
  removes a stale one only under `TM-SOCK-5`; the worker makes the peer check of `TM-SOCK-3`.)
- Under socket activation (`v0.5.0`) the service manager creates and owns the public socket;
  `TM-SOCK-1`, `TM-SOCK-2`, `TM-SOCK-6` are checked on what it passed before it is used, the
  agent never removes or replaces it, and `TM-SOCK-3` is unchanged (`ipc-contract.md` section
  8.1). The log of a directly started agent, `agent.log` beside the socket, mode `0600`, holds
  only what `TM-LEAK-1` and `TM-LEAK-2` let the agent log.
- `TM-SOCK-10` (mandatory, `v0.4.0`): The socket MUST carry use-case requests only: each is one
  thing a command does, and its answer is what that command prints. No request may return the
  user key, another key, the protected user key, a token or a cipher object, and no request may
  decrypt, encrypt or compare material the caller supplies. The key-service requests of protocol
  version 1 (`decrypt`, `encrypt`, `encrypt-compare`, `match-uri`, `open-blob`, `totp`,
  `password-hash`, and `unlock` in the form that carried the protected key) leave the socket (D9
  of #44); the story that removes the last one is #196.

### What a same-user process can ask (`v0.4.0`)

`TM-ACTOR-5` and `TM-ACTOR-6` are unchanged: the agent does not tell the CLI from another process
of the user, so such a process can send whatever the CLI can. With protocol version 2 that is:

- **Of an unlocked agent:** everything a command does. It can list the items, read every
  decrypted field and the TOTP code of any item, create, edit, delete and purge items and folders
  on the server, sync, lock and log out. That is the whole vault, as before.
- **Of a locked agent:** what needs no key: the status of the vault and of the background sync,
  the account (the email and the server), a sync, which makes the agent use the network and
  refresh its token, and a logout, which ends the session. It can try to unlock, at one key
  derivation per attempt and with no limit on attempts, as it could since `v0.1.0`; it can also
  read the state files and guess offline. With no session it can sign in to an account of its
  own choice, and the person would then be working in that account. With profiles (#66) it can name
  any profile in a request (`--profile` is a field of the request, not a secret) and can create a
  named profile by signing in under a new name, up to 8; the answers and the limits are those of
  the profile it names.
- **What it can no longer ask:** to decrypt a ciphertext that is not an item of the account, to
  turn a plaintext of its choice into a cipherstring without writing it to the server, to
  compare a value with a ciphertext, to match a URI against patterns of its choice, or to have a
  master password hash computed. The agent is no longer a general decryption and encryption
  service. This narrows what the socket offers; it is not a boundary against a same-user
  process, which reads the same data through the commands and the state files on disk.

From `v0.5.0` such a process can also connect to a worker's private socket, past the supervisor, and
ask that worker what a command can ask of its profile (section 3, accepted).

`ipc-contract.md` lists the requests one by one, with these risks beside them (#192).

## 7. Leak paths and redaction

Three classes. Anything not classified is treated as SECRET.

| Class | Data | Rule |
| :-- | :-- | :-- |
| SECRET | Master password, master password hash, all keys, access and refresh tokens, TOTP seeds and codes (the code of the second factor included), decrypted field values, cipherstring bodies, a raw cipher object (it holds cipherstring bodies), item plaintext on its way to the agent (a password, a TOTP secret, notes), generated passwords and passphrases, SSH private keys, a key file being imported and its passphrase, HTTP `Authorization` headers, HTTP request and response bodies, a line of the agent socket as a whole (a use-case request or its answer), the frames and the payload of a notification as received | Never in a log at any level, an error message, a panic message, or `Debug` output |
| PRIVATE | Email, item and folder names, URIs, usernames, device identifier, state directory and file paths, extra CA file path, the configuration file path and its values as written in the file (the pinentry program and its arguments included; an `agent` value that was refused included), the selector, the filters and the non-secret fields of a use-case request (a name, a username, a URI, a folder), SSH public keys, their fingerprints, the comment of an entry of the SSH identity list, server host key fingerprints, the learned pairs, and the SSH selectors and restrictions of the `agent` table | Only in logs at debug level. Never in an error shown by default |
| PUBLIC | The name of a valid profile (#66, #208), server host, KDF type and parameters, UUIDs (the user id included), revision dates, the time of the last sync, HTTP status codes, error kinds, counts, timings, the agent socket path and its directory, the name of a use-case request and the size of a line, the settings of the `agent` table in effect (durations and switches, after validation; not its SSH selectors and restrictions, which are PRIVATE), the outcome of a background sync (its trigger, the time of the last success, the time and the kind of the last failure), the state of the notification channel and the time it changed, the type number of a notification | Always allowed |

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
- The kinds `v0.4.0` adds are classified above (#191). Three notes. A use-case request or answer
  is classified by its parts, and the line as a whole is SECRET, so the agent logs the name of a
  request and never its content. A notification payload carries identifiers and dates that would
  be PUBLIC one by one, but it is server data that nothing has checked and no field of it is
  used (`TM-NET-8`), so it is logged as a type number and a count only. The agent's log is kept
  by whatever runs the agent (a journal, a file) for far longer than a command's stderr, so
  `TM-LEAK-2` matters more there: PRIVATE data appears at debug level only.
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
  or the environment. The child processes `tyr` starts are the configured pinentry (#46) and, from
  `v0.5.0`, for the `tyr agent` commands only, the `tyr-agent` beside it (found and checked as
  `TM-ACTOR-8` checks the pinentry), `systemctl` and `launchctl` (from fixed absolute paths, never
  `PATH`); nothing else can be started (`crate-layout.md`). Their arguments are fixed words and
  unit names and paths, their environment is inherited unchanged, and no secret is in either. The
  pinentry's `argv` is the program and the configured arguments, its environment is inherited
  unchanged, and the secret travels only on the pipe it answers on. `tyr-agent` starts
  `tyr-agent-worker` and nothing else, found only beside it and checked before every start
  (`ipc-contract.md` section 11.4); a worker starts none, and from `v0.6.0` only the configured
  pinentry, for the dialogs of the SSH sockets (#322). Pinentry is never asked to cache the
  password or hand it to a keyring. The "MUST NOT" stands: a worker's arguments (a profile name and
  settings) and environment (inherited unchanged) carry no secret.
- `TM-LEAK-6` (mandatory, `v0.1.0`, widened in `v0.4.0`): A decrypted value MUST be written to
  stdout only by a command whose purpose is to print it. Nothing SECRET MUST go to stderr. From
  `v0.4.0` the agent decides what is decrypted, so the rule starts there: the answer of a
  use-case request MUST carry only the decrypted values its command prints. From `v0.6.0` an SSH
  private key is one of those values under `TM-SSH-6`, and the public export of `TM-DISK-12` writes
  its values to files instead of stdout.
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
- `TM-CRYPTO-4` (mandatory, `v0.1.0`, amended in `v0.6.0`): Anything for organisations is **not
  vetted yet** and MUST NOT be used before an amendment. RSA and the signature crates were in the
  same state until `v0.6.0`: the crates of "SSH keys and signatures" below are vetted for the SSH
  agent and for nothing else. This widens `TM-CRYPTO-2` for those crates: Ed25519 comes from the
  `dalek-cryptography` organisation, and `rsa` and `curve25519-dalek` bring `crypto-primes`
  (`entropyxyz`) and `fiat-crypto`. The signature of a `session-bind` is verified with these crates
  only; a host key type none of them covers makes an unverified binding (`TM-SSH-8`).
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
| `sha1` | HMAC-SHA1 for TOTP ([RFC 6238][rfc6238]), called from `tyr-crypto`; and, inside `tungstenite` only, the `Sec-WebSocket-Accept` check of the notification channel (RFC 6455 section 4), over public values | 0.11 | MIT OR Apache-2.0 | None found ([repository][rc-hashes]) | None. Not for any other use. Pin `0.11` confirmed for #92 (2026-12-16); no `tyr` crate but `tyr-crypto` calls it |
| `rand`, `rand_core`, `chacha20` (transitive, through `tungstenite`) | Frame masking keys (RFC 6455 section 5.3), which are not secrets. No `tyr` crate depends on them directly, and nothing uses them for a key, an IV or an identifier | 0.10, 0.10, 0.10 | MIT OR Apache-2.0 | None found | None (`cargo deny`, 2026-12-25) |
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
- The advisory status is a snapshot. `just deny` re-checks it in CI (#3).
- A "none found" audit entry means a search of the repository, crates.io and the web found
  none. It does not mean the code is unsound.

### Parsing a blob cipher (#152)

A blob cipher is server-supplied input parsed in the process that holds the user key. Its JSON
container is read by `tyr-cipher-json` (in the CLI until `v0.3.0`, in the agent from `v0.4.0`) and
the crates that touch the key parse no JSON: Keyring receives the three strings and reads the CBOR
and COSE with `tyr-blob`, a strict decode-only reader of the project's
own, so no CBOR or COSE dependency is on the allowlist. It is safe Rust (`unsafe_code` is
forbidden), has no panicking path, reads definite lengths only, refuses tags, floats and other
simple values, bounds the depth and the input size and pre-allocates nothing from a declared length
(property tests). The envelope's outer structure and the protected header are parsed before
authentication; the content only after it. The worst case is a refused blob. No official client
writes a blob on an account `tyr` can unlock today, so this is reachable for real users only
once #121 lands.

### Parsing server answers in the agent (`v0.4.0`)

From `v0.4.0` every answer of the server is parsed in the process that holds the user key (section
3). The rules that keep that apart from the key:

- **Where JSON is parsed.** Server JSON is parsed in three adapters only: `tyr-api` (the answers,
  and it cuts each cipher object out of `/sync` as text without reading a field of it),
  `tyr-store` (the state files) and `tyr-cipher-json` (the fields of a cipher object). The crates
  that touch the user key (`tyr-crypto`, Keyring, `tyr-key-bridge`) parse no JSON and receive
  cipherstrings and plain values only. `crate-layout.md` sections 4 and 7 carry the rules that
  check it.
- **Bounds.** Every answer is read under a size and a time bound (`TM-NET-7`), the state files
  under the limits of `local-state.md`, and the parser's nesting depth is bounded. A cipher object
  the agent cannot read is skipped and counted, as before; it never stops a sync.
- **Before decryption.** A field is decrypted only after its MAC verified
  (`bitwarden-contracts.md`), so a forged ciphertext reaches the primitives of `tyr-crypto` and
  nothing after them.
- **The notification channel.** Its frames are parsed in `tyr-api`, under the limits of
  `bitwarden-contracts.md` section 23.9: a frame and a message of at most 64 KiB, a MessagePack
  reader of the project's own with a bounded depth that allocates nothing from a declared length
  and has no panicking path (property tests), and absolute deadlines. Only the type of a
  notification and, to tell an own write, its `ContextId` are read; nothing of a payload is used
  (`TM-NET-8`). `tungstenite` logs the upgrade request, token included, to the `log` crate at
  `trace`: `tyr-agent` installs no `log` logger, and the tree gate keeps `tracing-log` out of it.
- **The configuration file** is the other parsed input: at most 64 KiB of TOML that only the user
  or root could write (`TM-DISK-10`), read once.

### SSH keys and signatures (`v0.6.0`)

Checked on **2027-01-02** against crates.io, each crate's README and the
[RustSec advisory database][rustsec] (clone at commit `4aa6f0f`, dated 2027-01-01). No code of
`tyr` uses these crates yet. `TM-CRYPTO-3` binds them: only `tyr-crypto` calls them. The pins are
the versions an SSH story adds to the workspace (`TM-CRYPTO-5`).

| Crate | Purpose in `tyr` | Pin | Licence | Third-party audit | Open RustSec advisories (2027-01-02) |
| :-- | :-- | :-- | :-- | :-- | :-- |
| `ssh-key` (with `ssh-encoding`, `ssh-cipher`) | OpenSSH key formats (passphrase included), SSH signatures, key generation | 0.7.1 | Apache-2.0 OR MIT | None found ([repository][rc-ssh]) | None |
| `pkcs8` (with `pkcs5`, `pkcs1`, `sec1`, `der`, `spki`, `pem-rfc7468`) | PKCS#8 keys, encrypted included | 0.11 | Apache-2.0 OR MIT | None found ([repository][rc-formats]) | None |
| `ed25519-dalek`, `curve25519-dalek` (with `ed25519`, `fiat-crypto`) | Ed25519 signing, generation and verification | 3, 5 (5.1.1) | BSD-3-Clause; `ed25519` and `fiat-crypto` also MIT or Apache-2.0 | [Quarkslab, 2019][quarkslab], on older versions | None at these versions ([RUSTSEC-2026-0620][ra-curve] is patched in 5.1.0) |
| `rsa` (with `crypto-bigint`, `crypto-primes`) | RSA signing, generation and verification, SHA-2 only (`TM-SSH-9`) | 0.10 | MIT OR Apache-2.0 | The [`rsa` README][rc-rsa] links a 2019 audit and says the code has diverged significantly since. `crypto-bigint`: NCC Group, on an older version. `crypto-primes`: none found | None at 0.10.0. [RUSTSEC-2023-0071][ra-marvin] (timing, key recovery) is patched in 0.10.0: an older `rsa` MUST NOT be used |
| `p256`, `p384`, `p521` (with `ecdsa`, `rfc6979`, `elliptic-curve`, `primeorder`, `primefield`) | ECDSA **verification** of server host keys only | 0.14 (`p521` 0.14.1) | Apache-2.0 OR MIT | None: their READMEs say they were never audited ([repository][rc-curves]) | None at these versions (`p521` needs 0.14.1) |
| `bcrypt-pbkdf`, `blowfish`, `scrypt`, `salsa20`, `poly1305` | Decrypting passphrase-protected key files, inside `ssh-key` and `pkcs5` | As resolved | MIT OR Apache-2.0 | None found for the first four; NCC Group reviewed `poly1305`, before its AVX2 backend | None |

Notes:

- The ciphers and hashes these crates share with `tyr` (`aes`, `aes-gcm`, `cbc`, `hmac`, `pbkdf2`,
  `sha2`, `chacha20`) are the rows of the allowlist above.
- The features that stay **off**: `sha1`, `dsa`, `tdes` and `ppk` of `ssh-key`; `3des`,
  `des-insecure` and `sha1-insecure` of `pkcs8`. A key file that needs one is refused.
- A verification-only limit on `p256`, `p384` and `p521` is a review item: no tool checks it.
- `deny.toml` enforces this section and the allowlist by naming, for each gated crate, the crates
  that may depend on it, and by banning crypto crates that are not vetted. A crate that appears in
  neither is not caught by `cargo deny`: it stays a review item. `subtle`, `zeroize`, `base64ct`,
  `getrandom` and `rand_core` are not gated. `just deny` allows `unused-wrapper`, so that these
  crates can be gated before the code that brings them.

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

From `v0.4.0` these requirements bind the agent, which makes every request; the CLI makes none and
links no HTTP client and no TLS stack (`crate-layout.md` section 5). They cover the notification
channel as they cover a request: the same trust roots and extra CA file, plain text on loopback
only, and no redirect followed.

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
- `TM-NET-7` (mandatory, `v0.4.0`): Every answer of the server MUST be read under a bound on its
  size and a bound on its time, for a request and for the notification channel alike. An answer
  over a bound is a failed request, never a partial result. The bounds of a request are those of
  `tyr-api` (one 30-second timeout and 64 MiB, since `v0.1.0`; the requirement is new, the
  behaviour is not); those of the channel are `bitwarden-contracts.md`'s (#190).
- `TM-NET-8` (mandatory, `v0.4.0`): A notification MUST be trusted for nothing but scheduling one
  ordinary sync (D6 of #44): no field of its payload selects what is fetched, changed, deleted or
  shown. The syncs it schedules MUST be debounced and keep a minimum gap, and a failed sync or a
  failed connection MUST be retried with a backoff, so that the server cannot make the agent sync
  without pause. The channel is optional: without it the periodic sync goes on (D11 of #44). The
  values are `cli-surface.md`'s (#192).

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
  section 8). Both requests leave the socket in `v0.4.0` (`TM-SOCK-10`).

### Risks of the agent move (`v0.4.0`)

Accepted and documented beside those of section 3; they add no requirement.

- **The whole vault is downloaded for every change** (D6 of #44): a notification schedules a full
  `/sync`. `TM-NET-8` bounds how often.
- **A stale cache is silent.** A background failure is logged and kept for `tyr vault status`; the
  read commands serve the cache without a hint (D8 of #44).
- **The agent and the CLI can disagree on the configuration file**: the agent starts on a file
  whose `cli` or `pinentry` table the CLI refuses (`TM-DISK-10`), and a service unit can give the
  agent another `XDG_CONFIG_HOME` or `HOME` than the person's shell, so that it reads another
  file.
- **One version on both ends.** A CLI and an agent of different protocol versions refuse each
  other (D9 of #44); an agent left running across an upgrade serves nothing until it is
  restarted.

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
| `TM-ACTOR-8` | Pinentry only from the configured absolute path, checked before every start, no fallback; the `tyr-agent` and the worker that are started are checked the same way | mandatory | Linux, macOS | `v0.2.0`, widened `v0.5.0` |
| `TM-ASSET-2` | Device identifier is random and local | mandatory | all | `v0.1.0` |
| `TM-MEM-1` | Of the key hierarchy the agent keeps the user key only (from `v0.4.0` it also holds the tokens and the ciphertext cache) | mandatory | all | `v0.1.0`, restated `v0.4.0` |
| `TM-MEM-2` | Idle timeout zeroizes the user key (15 minutes by default, one timer per profile) | mandatory | all | `v0.1.0`, restated `v0.4.0` |
| `TM-MEM-3` | Lock zeroizes key and decrypted values; the tokens, the cache and the background sync stay | mandatory | all | `v0.1.0`, restated `v0.4.0` |
| `TM-MEM-4` | Logout deletes token file and cache; from `v0.4.0` the agent does it, stops the background work and drops its copies in memory | mandatory | all | `v0.1.0`, widened `v0.4.0` |
| `TM-MEM-5` | Exit zeroizes like lock, and the tokens in memory | mandatory | all | `v0.1.0`, widened `v0.4.0` |
| `TM-MEM-6` | Core dumps disabled; refuse to start otherwise | mandatory | Linux, macOS | `v0.1.0` |
| `TM-MEM-7` | Non-dumpable and no debugger attach; refuse to start otherwise | mandatory | Linux, macOS (tested on macOS 26.7.3, see section 4) | `v0.1.0` |
| `TM-MEM-8` | Secret types zeroize on drop, no exposing traits | mandatory | all | `v0.1.0` |
| `TM-MEM-9` | `mlock` on key pages | best-effort | Linux, macOS | `v0.1.0` |
| `TM-MEM-10` | `MADV_DONTDUMP` on key pages | best-effort | Linux (absent on macOS) | `v0.1.0` |
| `TM-MEM-11` | CLI disables core dumps and obeys the type rule | mandatory | Linux, macOS | `v0.1.0` |
| `TM-MEM-12` | Master password buffers, item plaintext, generated values, and from `v0.4.0` every secret of a use-case request or answer (the TOTP code of a sign-in, decrypted values) zeroized on both ends | mandatory | all | `v0.1.0`, widened `v0.3.0` and `v0.4.0` |
| `TM-MEM-14` | Lock, idle timeout and exit never wait for the network or the disk | mandatory | all | `v0.4.0` |
| `TM-MEM-15` | No decrypted value kept by the agent after its request is answered | mandatory | all | `v0.4.0` |
| `TM-DISK-1` | Cache is the server's cipher objects, unchanged (per cipher object since `v0.3.0`), on disk and in the agent's memory | mandatory | all | `v0.1.0`, changed `v0.3.0`, widened `v0.4.0` |
| `TM-DISK-2` | No decrypted field on disk | mandatory | all | `v0.1.0` |
| `TM-DISK-3` | Closed list of plaintext metadata, now with the user id and the plaintext fields of the cipher objects | mandatory | all | `v0.1.0`, restated `v0.3.0` |
| `TM-DISK-4` | Refresh token in state file; access token never on disk | mandatory | all | `v0.1.0` |
| `TM-DISK-5` | Files `0600` in a `0700` directory | mandatory | all | `v0.1.0` |
| `TM-DISK-6` | Atomic writes | mandatory | all | `v0.1.0` |
| `TM-DISK-7` | Refuse foreign or group- or world-readable files | mandatory | all | `v0.1.0` |
| `TM-DISK-8` | OS keyring for the refresh token | best-effort | Linux, macOS | `not yet` |
| `TM-DISK-9` | The disk, leak and network rules bind the agent, the only process that opens the state directory and uses the network; the CLI does neither | mandatory | all | `v0.4.0` |
| `TM-DISK-10` | Refuse an unsafe configuration file or directory; from `v0.4.0` the agent reads it at start, uses the `agent` table only and refuses to start on an unsafe or invalid file | mandatory | all | `v0.2.0`, widened `v0.4.0` |
| `TM-DISK-11` | State lock: a logout is not undone by work in flight, two logins do not overwrite each other, nothing is handed over or sent after the account changed during a prompt. `v0.3.0`: one advisory lock taken by each command. From `v0.4.0` in the agent: the `lock` file held for its life (one agent per state directory), syncs and writes of a profile one at a time with a bounded wait (`state_busy`), an account epoch of a profile checked at every commit, an account stamp of a profile on every request after a prompt | mandatory | all | `v0.3.0`, restated `v0.4.0` |
| `TM-SOCK-1` | Socket directory `0700`, user-owned, no symlink | mandatory | Linux, macOS | `v0.1.0` |
| `TM-SOCK-2` | Socket file `0600` under restrictive umask | mandatory | Linux, macOS | `v0.1.0` |
| `TM-SOCK-3` | Peer UID check on every connection | mandatory | Linux, macOS | `v0.1.0` |
| `TM-SOCK-4` | No abstract-namespace socket | mandatory | Linux | `v0.1.0` |
| `TM-SOCK-5` | Stale socket removal only after ownership check | mandatory | Linux, macOS | `v0.1.0` |
| `TM-SOCK-6` | Directory rule holds for fallback and override | mandatory | Linux, macOS | `v0.1.0` |
| `TM-SOCK-7` | Master password on the socket covered by `TM-MEM-12`; from `v0.4.0` also the TOTP code of a sign-in, item secrets and decrypted answers | mandatory | all | `v0.1.0`, widened `v0.4.0` |
| `TM-SOCK-9` | CLI checks the socket directory and file before connecting | mandatory | Linux, macOS | `v0.1.0` |
| `TM-SOCK-10` | Use-case requests only: no key, token or cipher object returned, no decryption or encryption of caller-supplied material | mandatory | all | `v0.4.0` |
| `TM-LEAK-1` | No SECRET in logs, errors, panics, `Debug` | mandatory | all | `v0.1.0` |
| `TM-LEAK-2` | PRIVATE only in debug logs | mandatory | all | `v0.1.0` |
| `TM-LEAK-3` | Unclassified data is SECRET | mandatory | all | `v0.1.0` |
| `TM-LEAK-4` | No secret in argv or environment; from `v0.3.0` no item secret either | mandatory | all | `v0.1.0`, widened `v0.3.0` |
| `TM-LEAK-5` | No secret to child processes through argv or environment; a closed list of child processes | mandatory | all | `v0.1.0`, widened `v0.5.0` |
| `TM-LEAK-6` | Decrypted values only on stdout of printing commands; from `v0.4.0` an answer carries only what its command prints | mandatory | all | `v0.1.0`, widened `v0.4.0` |
| `TM-LEAK-7` | Synthetic fixtures only | mandatory | all | `v0.1.0` |
| `TM-NET-1` | HTTPS with full validation | mandatory | all | `v0.1.0` |
| `TM-NET-2` | Plain HTTP for loopback only | mandatory | all | `v0.1.0` |
| `TM-NET-3` | No option to skip validation | mandatory | all | `v0.1.0` |
| `TM-NET-4` | Private CA only through an extra CA file | mandatory | all | `v0.1.0` |
| `TM-NET-5` | Cross-origin and downgrade redirects refused | mandatory | all | `v0.1.0` |
| `TM-NET-6` | Bundled `webpki-roots` trust roots | mandatory | all | `v0.1.0` |
| `TM-NET-7` | Every server answer bounded in size and in time | mandatory | all | `v0.4.0` |
| `TM-NET-8` | A notification only schedules a sync; debounce, minimum gap and backoff | mandatory | all | `v0.4.0` |
| `TM-CRYPTO-1` | Closed allowlist of crypto crates | mandatory | all | `v0.1.0`, widened `v0.4.0` |
| `TM-CRYPTO-2` | Primitives from RustCrypto, plus `subtle` and `getrandom` | mandatory | all | `v0.1.0` |
| `TM-CRYPTO-3` | Primitives called only from `tyr-crypto` (AES-256-GCM of blob ciphers included from `v0.3.0`) | mandatory | all | `v0.1.0` |
| `TM-CRYPTO-4` | Organisation crates unvetted, not used; RSA and signature crates vetted for SSH only | mandatory | all | `v0.1.0`, amended `v0.6.0` |
| `TM-CRYPTO-5` | Pins on the current major or minor | mandatory | all | `v0.1.0` |
| `TM-CRYPTO-6` | `rustls` with the `aws-lc-rs` provider, no `ring` | mandatory | all | `v0.1.0` |
| `TM-REL-5` | Release archives built by the release workflow, with SHA-256 checksums and verified build provenance | mandatory | all | `v0.1.0` |
| `TM-REL-6` | Release tags cannot be moved or deleted | mandatory | all | `v0.1.0` |
| `TM-SSH-1` to `TM-SSH-4`, `TM-SSH-6` to `TM-SSH-9` | SSH agent rules (section 11) | mandatory | Linux, macOS | `not yet` |

**From `v0.5.0`** these rows bind two kinds of process:

| ID | From `v0.5.0` |
| :-- | :-- |
| `TM-MEM-5`, `TM-MEM-6`, `TM-MEM-7`, `TM-MEM-12` | bind the supervisor and every worker |
| `TM-MEM-9`, `TM-MEM-10` | bind the workers, one key slot each; the supervisor has no key page |
| `TM-MEM-14` | a lock never waits on a worker: one silent for 1 second is killed |
| `TM-DISK-11` | one supervisor per state directory holds the `lock` file; the rest of the row is per worker |
| `TM-SOCK-1` to `TM-SOCK-7` | the private sockets too |
| `TM-SOCK-1`, `TM-SOCK-2`, `TM-SOCK-6` | under socket activation, checked on the socket the service manager passed, before it is used |
| `TM-LEAK-5` | the supervisor starts `tyr-agent-worker` and nothing else; `tyr agent` starts `tyr-agent`, `systemctl` and `launchctl`; no secret in arguments or environment |

**No worker outlives the supervisor** (`ipc-contract.md` section 11.4): on Linux without
exception; on macOS except a hung worker of a killed supervisor, which is a recorded limit and
goes under **Security status** with the cells below.

**From `v0.6.0`** the SSH agent changes what these rows promise. The changes are in force as
requirements, and take effect with the SSH code:

| ID | From `v0.6.0` |
| :-- | :-- |
| `TM-DISK-2`, `TM-DISK-12` | decrypted public keys, their file names and the learned fingerprints may reach disk; private keys never |
| `TM-DISK-3` | the closed list also holds the learned pairs |
| `TM-DISK-10` | the `agent` table may also hold SSH selectors and fingerprints; the agent also reads the `pinentry` table |
| `TM-ACTOR-8` | a worker starts the configured pinentry for the SSH sockets; one program per terminal and display may be named |
| `TM-LEAK-4` | the passphrase of a key file is not accepted in argv or the environment either |
| `TM-LEAK-6` | an SSH private key is printed as a password is |
| `TM-CRYPTO-2` | also the `dalek-cryptography` signature crates and the transitive crates named in section 8 |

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

### SSH agent (`v0.6.0`)

In force before any SSH code (`TM-SSH-5`). The design is `ssh-agent-contract.md`'s.
[`ssh-agent(1)`][ssh-agent] and [`ssh-add(1)`][ssh-add] are the prior art for the stance on
same-user processes and for the confirmation option and forwarding.

- `TM-SSH-1` (mandatory, `v0.6.0`): Every SSH agent socket, the default one of a profile and each
  scoped one, MUST be separate from the `tyr` IPC socket and MUST meet the same permission and
  peer-UID rules (`TM-SOCK-1` to `TM-SOCK-6`). It speaks the SSH agent protocol only: it lists
  public keys and signs, and `TM-SOCK-10` stays a rule of the `tyr` socket. A scope narrows what a
  client is offered. It is **not a boundary** against a process of the same user, which can connect
  to any socket and get signatures from any key that socket offers (`TM-ACTOR-5`).
- `TM-SSH-2` (mandatory, `v0.6.0`): Private keys MUST NOT be exported over any SSH agent socket
  and MUST NOT be written to disk. Only signatures and public data leave the agent on those
  sockets.
- `TM-SSH-3` (mandatory, `v0.6.0`): A locked vault MUST refuse to sign, on every SSH socket. The
  idle-timeout rule `TM-MEM-2` covers SSH keys.
- `TM-SSH-4` (mandatory, `v0.6.0`): Confirmation before signing MUST be available per key,
  because agent forwarding breaks the assumption that a same-user process is trusted. It MUST
  NOT be on by default.
- `TM-SSH-5` (mandatory, `v0.6.0`): The `v0.6.0` epic MUST amend this threat model and vet its
  signature crates (`TM-CRYPTO-4`) before any code is written.
- `TM-SSH-6` (mandatory, `v0.6.0`): On the `tyr` socket and in the CLI a private key follows the
  leak rules of a password. It is SECRET. The human view of `item get` masks it; an explicit
  `--field` reveal prints it and `item get --json` includes it; whatever re-prompt rule guards a
  password guards it too. It MUST NOT appear in `item list`, a log, an error, argv, the
  environment, an SSH socket or a file `tyr` writes.
- `TM-SSH-7` (mandatory, `v0.6.0`): Import of a key file. The CLI reads the file or stdin under a
  size bound and does not parse it; the agent decrypts and parses. A file that group or others can
  read MUST be refused, checked on the file that was opened. The passphrase comes from pinentry, a
  terminal with echo off or a stdin flag the person asks for, never from argv or the environment,
  is used once and is zeroized (`TM-MEM-12`). The source file MUST NOT be changed, copied or
  deleted. The key is stored in the item without its passphrase, protected by the encryption of the
  vault.
- `TM-SSH-8` (mandatory, `v0.6.0`): A `session-bind` counts only when its signature verified
  (`TM-CRYPTO-4`); an unverified one is **no binding**, and a forwarding one is refused. A key
  restricted to host keys is `strict` by default: hidden and refused without an allowed binding. A
  restriction set to `best-effort` **is not a protection**: a client that sends no binding is not
  restricted at all, and the documentation and the configuration reference MUST say so. A binding
  does not prove that a later signature request belongs to its session; the check of the signed
  data MUST be specified before host restrictions ship (`ssh-agent-contract.md` section 4.3).
- Dialogs (#322, part of `TM-SSH-3` and `TM-SSH-4`): an unlock or confirmation dialog for an
  SSH request MUST appear only on the terminal of the asking process while it is in the foreground
  there, or on a display as `agent.ssh.background_dialog` allows. A connection that declared
  itself forwarded MUST NOT get a terminal dialog. A dialog names the asking program and, for a
  signature, the key; neither is authentication (`TM-ACTOR-5`). An agent that cannot show the
  dialog refuses. A master password typed into a dialog obeys `TM-MEM-12`.
- `TM-SSH-9` (mandatory, `v0.6.0`): RSA signs and verifies with SHA-2 only (`rsa-sha2-256`,
  `rsa-sha2-512`). A request for an `ssh-rsa` (SHA-1) signature MUST fail, and an `ssh-rsa`
  binding counts as no binding. SHA-1 stays for the two uses of the allowlist only.

### Sync, tokens and cache in the agent (`v0.4.0`)

Until `v0.3.0` the agent ran the key derivation, held the user key and decrypted, with no network
and no disk, and the CLI did login, tokens, sync and the cache (#5). In `v0.4.0` (#44) the agent
does all of it, and the Identity and Vault use cases with it: the CLI prompts, sends use-case
requests and prints. This section was the constraint for that move; it is now the delivered rule,
amended before the move as it required (#191).

- `TM-DISK-9` (mandatory, `v0.4.0`): `TM-DISK-1` to `TM-DISK-7`, `TM-DISK-10`, `TM-DISK-11`,
  `TM-LEAK-*` and `TM-NET-*` bind the agent, as the table below says, and the memory rules for
  tokens (`TM-ASSET-1`) bind it too. The agent is the only process that opens the state directory
  and the only one that makes a request to the server. The CLI MUST NOT open a file of the state
  directory, MUST NOT make a request, and MUST NOT link the crates that do
  (`crate-layout.md` section 5).
  From `v0.5.0` "the agent" of this rule and of the table below is the supervisor and the workers:
  the workers open the files of their profiles and make every request to the server; the
  supervisor makes none, holds the `lock` file, moves the files of `default` at start without
  reading them and reads no state file, and reads `config.toml` (`TM-DISK-10`).
  `TM-LEAK-5` of the table below reads as section 7 states it.

| Rule | What it binds in the agent | What it stops binding in the CLI |
| :-- | :-- | :-- |
| `TM-DISK-1` | The cache it writes after a sync or a write, and its copy in memory: the server's cipher objects, unchanged | Everything: the CLI holds no cipher object |
| `TM-DISK-2` | No decrypted field reaches disk: no index, no temporary file, no export (from `v0.6.0` except the learned fingerprints of `TM-DISK-3`). With `TM-MEM-15` nothing decrypted is kept in memory either | Nothing: the CLI writes no decrypted value to a file of its own, except the public export of `TM-DISK-12` |
| `TM-DISK-3` | The closed list of plaintext metadata, for every state file it writes. The list is unchanged: the outcome of the background sync and the state of the notification channel are kept in memory only | Everything: the CLI writes no state |
| `TM-DISK-4` | The refresh token in its state file; the access token in memory only | Everything: the CLI holds no token |
| `TM-DISK-5` | The modes of the state directory and of every file it creates | Everything |
| `TM-DISK-6` | Every write of a state file, from a process that now lives for days: what a killed agent leaves is `local-state.md`'s (#193) | Everything for the state. `tyr config set` still writes the configuration file atomically (`TM-DISK-10`) |
| `TM-DISK-7` | The refusal of a foreign or too open state file, at start and whenever it reads one. An agent that finds one starts, reports the state error to every command and syncs nothing (#193) | Everything |
| `TM-DISK-10` | Its one read of `config.toml` at start, the `agent` table (from `v0.6.0` with the SSH selectors and fingerprints, and the `pinentry` table) | Nothing: the CLI reads and writes the file as before |
| `TM-DISK-11` | Keeping a logout from being undone, two logins from overwriting each other and a key from being handed over after a logout: inside one agent, and against a second agent on the same directory (#193 decides the mechanism), within `TM-MEM-14` | Everything: the CLI takes no lock |
| `TM-LEAK-1`, `TM-LEAK-2`, `TM-LEAK-3` | The agent's log, its errors and its panics, with the classes of section 7. The messages of an error it answers with reach the CLI's stderr, so they obey the same rule | Nothing: they bind both |
| `TM-LEAK-4` | It accepts no secret in its arguments or its environment | Nothing: the CLI still takes secrets by prompt or stdin only |
| `TM-LEAK-5` | It starts no child process, as before (from `v0.6.0` a worker starts the pinentry for the SSH sockets) | Nothing: the CLI starts the pinentry only |
| `TM-LEAK-6` | An answer carries only the decrypted values its command prints | Nothing: stdout and stderr are the CLI's |
| `TM-LEAK-7` | Unchanged | Unchanged |
| `TM-NET-1` to `TM-NET-6` | Every request and the notification channel, in `tyr-api` | Everything: the CLI makes no request and links no TLS stack |
| `TM-NET-7`, `TM-NET-8` | New with the move | Never bound it |

What does not move: `TM-MEM-11` (the CLI still handles the master password and decrypted values
briefly, so it still disables core dumps and obeys the type rule), `TM-SOCK-9`, `TM-ACTOR-8` and
the prompts.

The move landed in three stories (#194 the account commands and the sync, #195 the reads, #196 the
writes), and `main` worked after each. Until #196 the CLI still opened the cache and made the
requests of the commands that had not moved; the rules above bound it for those, as in `v0.3.0`. No
release was cut in between.

### OS keyring

`TM-DISK-8` records the OS keyring for the refresh token as a constraint with milestone `not
yet`. It is out of scope for `v0.1.0`. Clipboard handling and Windows are also out of scope.

## 12. What other documents own

| Topic | Owner |
| :-- | :-- |
| KDF floor, MAC before decrypt, unauthenticated cipherstring types, unknown encryption or KDF types, known-answer vectors | #15 (`bitwarden-contracts.md`) and #2 sub-issue B |
| Socket path, framing, request set, agent start and discovery, which side decrypts | #5; for protocol version 2, #192 (`ipc-contract.md`) |
| Command names, flags, the prompting channel among the allowed ones, exit codes, the idle timeout setting's name | #7; the `agent` table, the background sync and its values, #192 (`cli-surface.md`) |
| The state files, who writes them and what serialises it | `local-state.md`; for the agent, #193 |
| The notification channel: its contract, its limits, the crates a client needs | #190 (`bitwarden-contracts.md`), #198 |
| Crate names and boundaries, `arch-lint` rules | #14; for the agent move, #191 (`crate-layout.md`) |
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
- Issues in `jaoppb/tyr`: epic #1, #2, #3, #4, #5, #7, #14, #15; for `v0.4.0`, epic #44 and #191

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
[rc-ssh]: https://github.com/RustCrypto/SSH
[rc-formats]: https://github.com/RustCrypto/formats
[rc-rsa]: https://github.com/RustCrypto/RSA/blob/master/README.md
[rc-curves]: https://github.com/RustCrypto/elliptic-curves
[quarkslab]: https://blog.quarkslab.com/security-audit-of-dalek-libraries.html
[ra-curve]: https://rustsec.org/advisories/RUSTSEC-2026-0620.html
[ra-marvin]: https://rustsec.org/advisories/RUSTSEC-2023-0071.html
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
