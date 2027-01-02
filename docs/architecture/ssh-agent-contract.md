# SSH agent contract (`v0.6.0`)

## 1. Purpose, scope and status

This is the contract of the SSH agent of `v0.6.0` (#45). It is written in steps: the spike #72
decided which keys the agent offers, over which sockets and in which order. #322 wrote the core
contract, sections 8 to 13: sockets, protocol, unlocking, confirmation, configuration, and the keys
of the vault. Later issues of #45 write the rest ([section 7](#7-owned-by-later-issues-of-45)). No
code implements any of it yet.

The decisions of #72 and of #322 were confirmed by the maintainer on 2027-01-02. Those of #72 do
not change
[`threat-model.md`](threat-model.md): [section 6](#6-threat-model-amendments-this-contract-needs)
lists the amendments they need. #321 wrote them into that document, which is now the rule. Those
of #322 amend it in the same change as this text.

Examples and identifiers use synthetic data only (`TM-LEAK-7`). `bitwarden/clients`,
`bitwarden/server`, `bitwarden/sdk-internal`, `vaultwarden` and OpenSSH are read to understand
behaviour; no code is copied.

Taken as given:

- `TM-SSH-1` to `TM-SSH-5` and `TM-CRYPTO-4` (`threat-model.md` sections 8 and 11).
- Agent-forwarding features, certificates and hardware-backed keys are non-goals
  ([`roadmap.md`](roadmap.md#8-v060-ssh-agent), #45).
- A supervisor and one worker per profile, at most 8 profiles; the supervisor binds the sockets and
  passes the listeners to the workers ([`ipc-contract.md`](ipc-contract.md) section 11).
- The `agent` table of the configuration file names no program, file path, host or URL, and the
  agent reads the file once, at start ([`cli-surface.md`](cli-surface.md) section 13,
  `TM-DISK-10`).
- Vault custom fields are `v0.7.0` (#51).

## 2. The problem and the protocol facts

A client asks the agent for its keys and offers them to the server one by one. The server closes
the connection after too many refusals. A vault with many SSH keys, all advertised, can therefore
hide the right key behind the limit. What the agent lists, and in which order, decides whether the
login works.

Sources read on 2027-01-02:

- [RFC 9987][rfc9987], "Secure Shell (SSH) Agent Protocol", May 2026.
- `openssh-portable` at commit [`af99465`][openssh] (`OpenSSH_10.7p2`): the files named below.

| Fact | Source |
| :-- | :-- |
| A client asks for identities with `SSH_AGENTC_REQUEST_IDENTITIES` (11); the answer `SSH_AGENT_IDENTITIES_ANSWER` (12) carries key blobs and comments | RFC 9987 sections 5.5 and 8.1 |
| `ssh` tries agent keys that an `IdentityFile` names, then the other agent keys, then keys only on disk. Within each agent group, plain keys keep the order the agent listed them in | `sshconnect2.c`: `pubkey_prepare`, `order_identities_by_prio` |
| With `IdentitiesOnly yes`, agent keys that no configured identity names are not used | `sshconnect2.c`: `pubkey_prepare`; `ssh_config(5)` |
| `IdentityAgent` selects the agent socket for a `Host` block and overrides `SSH_AUTH_SOCK` | `ssh_config(5)` |
| `sshd` disconnects when the failed authentications of a connection reach `MaxAuthTries`, default 6 | `auth2.c`: `userauth_finish`; `sshd_config(5)` |
| Through `V_10_5_P1`, every public key the server refuses is one failure, so with the defaults the right key must be among the first 6 offered | `auth2.c` at `V_10_5_P1` |
| From `V_10_6_P1`, refused public key queries are free up to a budget (`PubkeyAuthOptions max-pk-ok`, default 6) and count only after it, so with the defaults the right key must be among the first 12 | `auth2-pubkey.c`: `userauth_pubkey`; `sshd_config(5)` |
| `ssh` asks the agent to sign only after the server answered that it accepts that public key (`SSH2_MSG_USERAUTH_PK_OK`) | `sshconnect2.c`: `userauth_pubkey`, `input_userauth_pk_ok` |
| Before it asks for identities, `ssh` sends the extension `session-bind@openssh.com`: server host key, session identifier, the server's signature over it, `is_forwarding` | `sshconnect2.c`: `get_agent_identities`; `PROTOCOL.agent` section 1 |
| The restriction of agent keys to destinations, which the extension serves, arrived in OpenSSH 8.9 | [release notes of 8.9][openssh89] |
| The binding carries the host key, never a host name | `PROTOCOL.agent` section 1 |
| `ssh-agent` leaves out of the identity list the keys that are not permitted for the bound destination | `ssh-agent.c`: `process_request_identities`, `identity_permitted` |
| Before `ssh-agent` signs with a destination-constrained key, it also checks that the data to sign is a user authentication request for the session bound last, and for that host key when the request names one | `ssh-agent.c`: `process_sign_request2` |

Both figures for `MaxAuthTries` assume no other failed attempt on the connection. Servers may set
other values, and other servers and clients may behave differently.

## 3. Options evaluated

| Option | For | Against | Security under `TM-SSH-1` to `TM-SSH-5` | Outcome |
| :-- | :-- | :-- | :-- | :-- |
| Advertise everything, fixed | What `ssh-agent`, Bitwarden desktop and `rbw` do; a new key works at once | Fails past the server's limit unless `ssh_config` is edited per host | Every server contacted sees every public key offered | Default of the default socket only |
| Advertise nothing until selected | Least exposure; the failure cannot happen by accident | Does nothing out of the box | Smallest list | Rejected |
| Filter by folder | Organised in any Bitwarden client, syncs, no restart to move a key | One folder per item; a rename empties a scope unless the id is used | Folder names are PRIVATE and sit in the configuration | Chosen, with fingerprints |
| Filter by fingerprint list | Exact, ordered, a key can be in several scopes | Configuration edit and restart per new key; per machine | Fingerprints in the configuration need a class | Chosen, with folders |
| Marker on the item (custom field) | Syncs with the item | Custom fields are `v0.7.0` (#51) | None new | Follow-up after #51 |
| One socket for all profiles | One `SSH_AUTH_SOCK` | More keys per list; the supervisor would merge lists and route signatures | Accounts mix on one socket | Rejected |
| One socket per profile | Accounts never mix; a worker needs only its own keys | Up to 8 sockets | Each under `TM-SSH-1` | Chosen |
| Scoped sockets in a profile | `IdentityAgent` per `Host` solves the problem with plain `ssh_config` | More sockets to bind and protect; `sun_path` length; a schema for scopes | Each under `TM-SSH-1`; a same-user process can connect to any of them, so a scope is not a boundary against it | Chosen |
| Static order only | No state, nothing to vet | Does not fix an unconfigured vault | None new | Part of the order, not enough alone |
| Learned order per host key | Repeat connections work with no configuration | Not the first connection; needs a client that binds; state that maps hosts to keys | The state file is a record of the servers used | Chosen, on disk |
| Learned order in memory only | Nothing on disk | Lost at every restart | None new | Rejected in favour of the state file |
| Host-bound filtering | A real control, as `ssh-add -h` | Signature verification to vet for every host key type; host key rotation needs a configuration edit | Only as strong as the verification; `best-effort` entries protect nothing against a client that skips the binding | Chosen |
| Host names resolved through `known_hosts` by the agent | Nicest to write | The agent would read a user file outside its state directory; hashed entries, markers, wildcards; editing `known_hosts` widens a key's reach | Amends `TM-DISK-10` | Rejected |
| Allowed hosts stored in the vault | Syncs | Needs custom fields | None new | Follow-up after #51 |
| Public key to stdout | No file written by `tyr` | A shell loop for many keys | None new | Chosen |
| Public keys into a directory | One command keeps `~/.ssh` in step | First CLI write outside stdout and the configuration: modes, name sanitising, overwrite and delete rules | Public keys on disk; never private keys (`TM-SSH-2`) | Chosen |
| Generated `ssh_config` fragment | Most automatic | `tyr` owns a file `ssh` reads; needs host patterns | A wrong block points a host at the wrong socket or key, never leaks a private key | Chosen, fed by a table only the CLI reads |
| Host patterns from `known_hosts` or from flags | Nothing extra in the configuration | Ambiguous or not reproducible | None new | Rejected |

## 4. Chosen mechanisms

These are requirements on the implementation. Table and key names, paths, verbs and formats are not
fixed here ([section 7](#7-owned-by-later-issues-of-45)).

### 4.1 Sockets

- There is **one SSH socket per profile**, at a stable, predictable path, serving only the keys of
  that account.
- A profile can have **scoped sockets** besides it, each meant for `IdentityAgent` in `ssh_config`.
  Their number per profile is capped; the section on sockets sets the number.
- Every SSH socket is under `TM-SSH-1`. A scope narrows what a client is offered; it is **not a
  boundary** against a process of the same user, which can connect to any socket.

### 4.2 Which keys a socket offers

- The default socket of a profile advertises **every SSH key of the profile** when nothing is
  configured. It can be narrowed with the selectors below, as an include list or an exclude list.
- A **scope** is a named entry of `config.toml` that may name **vault folders, key fingerprints
  (SHA256), or both**. A folder is named by name or id, as `--folder` allows.

### 4.3 Host-bound keys

- A vault key or a scope can be restricted to a list of servers, written as **SHA256 fingerprints
  of server host keys** in `config.toml`. The agent reads no host name and no `known_hosts`.
- A restricted key is listed, and signs, only on a connection with a verified binding to an
  allowed host key.
- What happens on a connection **without** a binding is chosen per restriction. Such clients
  include OpenSSH before 8.9, SSH libraries that do not send the extension, and some git and IDE
  integrations.
  - `strict`, the default: the key is hidden and a signature request for it is refused.
  - `best-effort`: the key is offered as if unrestricted. This is not a protection: a client that
    sends no binding is not restricted at all.

A binding proves that some session with that host key exists, not that a later signature request
belongs to it. `ssh-agent` closes that gap by checking the data it signs
([section 2](#2-the-problem-and-the-protocol-facts)). The signing section must decide this check
before host restrictions ship; without it, a client that holds a binding to an allowed server can
ask for a signature for another one. The proposed rule is the check of `ssh-agent`.

### 4.4 `session-bind@openssh.com`

- `v0.6.0` accepts the extension and uses it for learned ordering (4.5) and host-bound keys (4.3).
- The signature of the binding is verified. An unverified binding counts as **no binding**.
- A binding with `is_forwarding` set is refused and leaves the connection unbound: forwarding is a
  non-goal of #45.

### 4.5 Order of the identity list

On a bound connection:

1. the key learned for that host key;
2. the keys named by fingerprint, in the order written in the configuration;
3. the rest, by item name and then item id.

Without a binding the order is the same without step 1. It never depends on revision dates, so the
list does not reshuffle between requests.

**Learned pairs.** The agent remembers which vault key last signed for a server host key. A pair is
recorded only from a signature request on a connection with a verified binding. The pairs are a
**state file per profile** (host key fingerprint and vault key fingerprint), under the `TM-DISK`
rules, bounded (the oldest pairs are dropped), and cleaned on sign-out and when a key is deleted.

### 4.6 When a change takes effect

Scopes, selectors and host restrictions are read at agent start with the rest of the agent
configuration, so a change needs an agent restart. Moving a key between folders takes effect at the
next sync.

### 4.7 Public keys and `ssh_config`

`tyr ssh` offers all three of these. The CLI writes every file; the agent writes none of them.

- Print one public key to stdout, in OpenSSH format.
- Write the public keys into a directory the person names, and remove the files of keys that are
  gone.
- Generate an `ssh_config` fragment.

The fragment comes from a configuration table that **only the CLI reads**, which maps `Host`
patterns to a scope or a key. A scope becomes a `Host` block with `IdentityAgent` set to its
socket; a key becomes a block with `IdentityFile` and `IdentitiesOnly yes`.

## 5. Risks

- The scope is large for a first SSH release: scoped sockets, verified bindings, a state file and
  three forms of export. The issues drafted from this contract should be sliced so that the default
  socket with static order ships first.
- Host binding depends on vetting signature verification for RSA, ECDSA and Ed25519 host keys. A
  type that is not vetted silently makes `strict` keys unusable on servers of that type.
- `strict` keys do not work from clients without `session-bind`, and `best-effort` is easy to
  mistake for protection.
- Refusing a forwarding binding does not stop a client from forwarding the agent. Unrestricted and
  `best-effort` keys stay usable over such a connection.
- The learned-pairs file records which servers a person logs in to.
- A server that rotates its host key needs a configuration edit and an agent restart.
- Two lists must be kept in step: host key fingerprints (agent) and `Host` patterns (CLI).

## 6. Threat-model amendments this contract needs

The amendment issue of #45 (`TM-SSH-5`, #321) wrote these into `threat-model.md`, which holds the
final wording and numbers. The rules below are the proposals as #72 made them.

| Subject | Rules touched | Proposed rule |
| :-- | :-- | :-- |
| Several SSH sockets per profile | `TM-SSH-1` | It binds every default and scoped socket. A scope is a convenience, not a boundary against a same-user process |
| Host key and vault key fingerprints in the `agent` table | `TM-DISK-10`, `cli-surface.md` section 13 | A fingerprint does not count as a host, as the agent never connects to it; widen the "durations and switches only" wording |
| The learned-pairs state file | `TM-DISK-2`, `TM-DISK-3`, `local-state.md` | A new file, class PRIVATE, bounded, removed on sign-out and on key deletion. It holds values derived from the vault in clear |
| Class of SSH public keys, their fingerprints and the comment of the identity list | `TM-LEAK-3` | PRIVATE. Unclassified they are SECRET and could not be printed or written |
| Public keys written to a directory, and the `ssh_config` fragment | `TM-DISK-2`, `TM-LEAK-6`, `TM-DISK-9` | The CLI may write decrypted public keys, and the names used for their files, to a path the person names, and the fragment. Its first writes outside stdout and the configuration file |
| Verification of the `session-bind` signature | `TM-CRYPTO-4` | The signature verification crates for the host key types are vetted like any other. Until a type is vetted, a binding with that type is unverified (no binding) |
| `strict` and `best-effort` | `threat-model.md` section 11 | State that `best-effort` is not a protection |
| Every SSH socket | `TM-SSH-2`, `TM-SSH-3` | Restated for each socket: no private key leaves, and a locked vault refuses to sign on all of them |

## 7. Owned by later issues of #45

These are open. #329 writes them, except the follow-ups.

- **Sockets:** the path scheme of the scoped sockets and the cap on scopes.
- **Configuration:** table and key names for scopes, include and exclude lists, host restrictions
  with `strict` or `best-effort`, and the CLI-only table of `Host` patterns; their validation and
  `config_invalid` cases.
- **Protocol:** a second binding on one connection, and what a connection may still bind after a
  refused forwarding binding.
- **Signing:** the check of the signed data against the binding (4.3).
- **State:** the format, bound and locking of the learned-pairs file in `local-state.md`.
- **CLI:** the verbs of `tyr ssh` for scoped socket paths, the host key fingerprint helper, the
  export directory and `ssh_config`; file modes, name sanitising and deletion rules of the export.
- **Follow-ups to draft after #51:** a marker on the item and allowed hosts, both stored in vault
  custom fields.

## 8. Sockets of `v0.6.0`

- **Path.** The SSH socket of a profile is `<public socket>.ssh/<profile>/ssh.sock`, where
  `<public socket>` is the path of the public socket as [`ipc-contract.md`](ipc-contract.md)
  section 3 computes it, `TYR_AGENT_SOCK` included. With the usual runtime directory:
  `$XDG_RUNTIME_DIR/tyr/agent.sock.ssh/default/ssh.sock`. Two agents never share a directory of
  SSH sockets, since their public sockets differ. `tyr ssh socket` prints the path.
- **Length.** The path is the public one plus 14 bytes plus the profile name. With the macOS
  default, the profile `default` fits `sun_path` (104 bytes) for a user name of up to 32 bytes; a
  long user name and a long profile name together may not. The agent refuses to start, exit 1,
  when the path of an existing profile is too long, and says so. For a profile signed in later it
  logs one `warn` line and serves no SSH socket for it.
- **Who binds.** The supervisor binds and listens, as for the private sockets
  (`ipc-contract.md` section 11.2), and passes the listener to the worker, which never binds.
  Socket activation of the public socket does not change this.
- **When.** For every profile that has a worker, from the start of the worker. The supervisor keeps
  the listener across restarts of the worker, so a connection made meanwhile waits in the backlog.
  A profile that signed out keeps its socket and lists nothing. A reservation that is dropped
  (`ipc-contract.md` section 11.6) removes it.
- **Permissions.** `TM-SOCK-1` to `TM-SOCK-6`: both directories mode `0700`, the socket `0600`,
  a stale file removed first, and the worker checks the peer's user id.
- **Switch.** `agent.ssh.enabled`, default `true` ([section 11](#11-configuration-keys)). When it
  is `false` for a profile, no socket of that profile is bound.
- There is **no socket for all profiles** (#72). A person who wants a second profile for a host
  uses `IdentityAgent`.

## 9. The protocol

[RFC 9987][rfc9987]. A message is a `uint32` length and that many bytes, of which the first is the
type. The agent accepts messages of at most 256 KiB, the bound of `ssh-agent`, and closes the
connection on a longer or malformed one. One connection is served in order. Buffers that held data
to sign or a signature are handled as `TM-MEM` requires; nothing of a message is logged.

| Request (number) | Answer |
| :-- | :-- |
| `SSH_AGENTC_REQUEST_IDENTITIES` (11) | `SSH_AGENT_IDENTITIES_ANSWER` (12), 9.1 |
| `SSH_AGENTC_SIGN_REQUEST` (13) | `SSH_AGENT_SIGN_RESPONSE` (14) or `SSH_AGENT_FAILURE` (5), 9.2 |
| `SSH_AGENTC_EXTENSION` (27) | 9.3 |
| Adding (17, 25, 20, 26), removing (18, 19, 21), locking (22, 23) and every other type | `SSH_AGENT_FAILURE` |

The agent never takes a key over the socket and `ssh-add -x` does not lock it: `tyr vault lock`
does.

### 9.1 Identities

- The list holds the public key of every SSH key item of the profile that is personal, untrashed,
  readable and of a supported type. **Supported** are Ed25519 and RSA of 2048 to 4096 bits. Every
  other key, ECDSA included, is left out; the log holds the count.
- The agent derives the public key and the fingerprint from the private key and does not trust the
  stored `publicKey` and `keyFingerprint`
  ([`bitwarden-contracts.md`](bitwarden-contracts.md) section 24).
- The comment of a key is the item name, control characters replaced by `?`.
- Order: lower-cased item name, then the name as stored, then item id
  ([4.5](#45-order-of-the-identity-list), which adds the learned and configured keys later).
- **Locked.** A locked profile asks for the master password as [section
  10](#10-unlocking-and-confirmation) allows. When no dialog is allowed, or it ends without an
  unlock, the answer is a list of **zero** identities. The same answer is given for a profile that
  is not signed in or has no synced vault, without a dialog.

### 9.2 Signing

- The key blob of the request must be one the socket lists. Otherwise `SSH_AGENT_FAILURE`.
- Ed25519 signs as `ssh-ed25519`, with no flag. RSA signs `rsa-sha2-256` under
  `SSH_AGENT_RSA_SHA2_256` (2) and `rsa-sha2-512` under `SSH_AGENT_RSA_SHA2_512` (4), the latter
  when both are set. No flag for RSA asks for `ssh-rsa` (SHA-1) and fails (`TM-SSH-9`). An unknown
  flag bit fails.
- A locked profile unlocks as for the identity list; without an unlock the request fails
  (`TM-SSH-3`).
- A successful signature restarts the idle timer (`ipc-contract.md` section 8.4). An identity
  list does not, so a client that only lists keys cannot keep a profile unlocked.

### 9.3 Extensions

- An extension the agent does not support is answered `SSH_AGENT_FAILURE` (RFC 9987 section 5.8).
  `SSH_AGENT_EXTENSION_FAILURE` (28) is only for a supported extension that failed.
- `query` (RFC 9987 section 5.8.1) is answered `SSH_AGENT_EXTENSION_RESPONSE` (29) with the names
  of the supported extensions. Until `session-bind@openssh.com` is implemented the list is empty.
- **The forwarding flag is read from the first slice that shows a dialog**, before the rest of
  `session-bind` exists: a connection that sent `session-bind@openssh.com` with `is_forwarding`
  set gets **no terminal dialog** ([10.2](#102-where-a-dialog-appears)). The flag only restricts,
  so no signature needs verifying for it. The answer stays `SSH_AGENT_FAILURE`.

## 10. Unlocking and confirmation

The worker of the profile starts the configured pinentry itself
([`pinentry-protocol.md`](pinentry-protocol.md) section 8). The supervisor starts none and the
agent never asks through a terminal of its own.

### 10.1 Which requests ask

- **Unlock.** An identity list or a signature for a locked, signed-in profile asks for the master
  password, up to 3 attempts. There is **one unlock dialog per profile at a time**: requests that
  arrive meanwhile wait for it and share its result, a cancel included. A request that may show no
  dialog does not wait and is answered as locked. An unlock by `tyr vault unlock` meanwhile closes
  the dialog and serves the waiting requests.
- **Confirmation.** A signature asks when the key is selected by `agent.ssh.confirm.folders` or
  `agent.ssh.confirm.fingerprints`, or its item has the master password re-prompt flag
  (`reprompt` 1). Either turns it on and neither turns the other off. By default nothing is
  selected (`TM-SSH-4`). **Every signature asks**; no answer is remembered. The dialogs of one
  profile are shown one at a time.
  - An item with the re-prompt flag asks for the **master password**, and the agent verifies it
    before it signs (3 attempts).
  - A key selected by the configuration alone asks **yes or no**.
- A refusal, a cancel, a timeout, a wrong password three times, no pinentry for the situation, or a
  pinentry that fails refuses the signature. A dialog is closed after 60 seconds, and when the
  client that caused it disconnects.

The folder rule fails closed: when a folder named in `confirm.folders` (by name or id, as
`--folder`) matches no folder of the vault, **every SSH key of the profile requires confirmation**
and the log warns. A fingerprint that matches no key only warns.

### 10.2 Where a dialog appears

The agent looks at the process on the other end of the SSH socket (`SO_PEERCRED` on Linux,
`LOCAL_PEERPID` on macOS).

- **A terminal dialog** appears only on the controlling terminal of that process, and only when its
  process group is the foreground process group of that terminal. There is no command that
  registers a terminal. The dialog goes to the `tty` pinentry with `ttyname` set to that terminal,
  and `ttytype`, `lc-ctype` from `TERM`, `LC_ALL`, `LC_CTYPE` or `LANG` of that process; no other
  variable of it is read or kept. `ttytype` is `xterm` when `TERM` cannot be read.
- A process with no controlling terminal, in the background, or on a forwarded connection (9.3)
  is a **background request**. `agent.ssh.background_dialog` decides what it gets through the
  `gui` pinentry: `confirm` (default) confirmations only, `all` unlock too, `none` nothing. A `gui`
  dialog needs `DISPLAY` or `WAYLAND_DISPLAY` in the environment of the agent on Linux; on macOS it
  needs none.
- A side of `pinentry.program` that is missing means no dialog there. There is no fallback to the
  other side or to a terminal prompt.

The dialog names the asking program (its process name, control characters replaced, cut to 64
bytes) and the profile; a confirmation names the key by item name and fingerprint. This is what
tells two requests apart. It is not authentication: a process of the same user can call itself
anything (`TM-ACTOR-5`).

## 11. Configuration keys

Every key is in the `agent` table and may be set per profile
([`cli-surface.md`](cli-surface.md) sections 13.2 and 13.9). The agent reads them once, at start.

| Key | Type | Values | Default |
| :-- | :-- | :-- | :-- |
| `agent.ssh.enabled` | boolean | `true`, `false` | `true` |
| `agent.ssh.background_dialog` | string | `confirm`, `all`, `none` | `confirm` |
| `agent.ssh.confirm.folders` | array of strings | at most 64 folder names or ids, none empty | `[]` |
| `agent.ssh.confirm.fingerprints` | array of strings | at most 64 of `SHA256:` and 43 base64 characters | `[]` |

A wrong type or a value out of these bounds is `config_invalid`, and the agent does not start (exit
16). The dialogs also use `pinentry.program` and `pinentry.args` (`cli-surface.md` section 13.2).

Because folder names are PRIVATE and a worker takes no configuration file, these settings and the
pinentry reach a worker on an inherited descriptor, not in its arguments (`ipc-contract.md` section
11.4).

## 12. Keys in the vault

- The item format is [`bitwarden-contracts.md`](bitwarden-contracts.md) section 24.
- `tyr ssh generate` makes a key in the agent: Ed25519 by default, or RSA of 4096 bits.
- `tyr ssh import` takes an OpenSSH or PKCS#8 private key, encrypted or not, from a file or stdin,
  under `TM-SSH-7`. Only supported types are imported.
- The private key follows the rules of a password (`TM-SSH-6`): masked by `item get`, printed by
  `item get --field private-key` and `item get --json`, never written to a file.
- Verbs, output, errors and exit codes: [`cli-surface.md`](cli-surface.md) section 3.32. Requests:
  [`ipc-contract.md`](ipc-contract.md) section 6.27.

## 13. Delivery and risks of sections 8 to 12

| Story | Brings |
| :-- | :-- |
| #323 | Section 24 of the Bitwarden contracts: reading, and the version header on `/sync` |
| #324 | Sections 8 and 9.1, `query` and unknown extensions, `agent.ssh.enabled`, `tyr ssh list`, `public-key`, `socket`; unlocking on a request (10.1, 10.2) with its configuration |
| #325 | Section 9.2 |
| #326 | Confirmation (10.1) |
| #327, #328 | Section 12 |

- Unlock dialogs can be caused by any program that connects to the socket, `ssh` to a host with a
  key file included.
- Two profiles can show a dialog on one terminal at the same time.
- The forwarding rule of 9.3 needs a client that sends `session-bind` (OpenSSH 8.9 or later). An
  older client that forwards the agent from a foreground terminal can get a terminal dialog while
  it also reads that terminal, so keys typed could reach the remote host. Do not forward the agent
  with such a client.
- Finding the asker's terminal is code per operating system. A process id can be reused between
  the check and the dialog; that needs a same-user process (`TM-ACTOR-5`).
- An agent started by a service manager may have no display variables; graphical dialogs then fail
  and the request is refused.

## 14. References

- [RFC 9987][rfc9987], Secure Shell (SSH) Agent Protocol.
- [`openssh-portable`][openssh]: `PROTOCOL.agent`, `sshconnect2.c`, `ssh-agent.c`, `auth2.c`,
  `auth2-pubkey.c`, `ssh_config(5)`, `sshd_config(5)`.
- [OpenSSH 8.9 release notes][openssh89].

[rfc9987]: https://www.rfc-editor.org/rfc/rfc9987
[openssh]: https://github.com/openssh/openssh-portable/tree/af9946577240b05808a4b0da27a791525c003b5e
[openssh89]: https://www.openssh.org/txt/release-8.9
