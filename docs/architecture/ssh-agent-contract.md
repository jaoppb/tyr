# SSH agent contract (`v0.6.0`)

## 1. Purpose, scope and status

This is the contract of the SSH agent of `v0.6.0` (#45). It is written in steps: the spike #72
decided which keys the agent offers, over which sockets and in which order, and later issues of #45
write the rest ([section 7](#7-owned-by-later-issues-of-45)). No code implements any of it yet.

The decisions of #72 were confirmed by the maintainer on 2027-01-02. They do not change
[`threat-model.md`](threat-model.md): [section 6](#6-threat-model-amendments-this-contract-needs)
lists the amendments they need. #321 wrote them into that document, which is now the rule.

Examples and identifiers use synthetic data only (`TM-LEAK-7`). `bitwarden/clients`,
`bitwarden/server`, `bitwarden/sdk-internal`, `vaultwarden` and OpenSSH are read to understand
behaviour; no code is copied.

Taken as given:

- `TM-SSH-1` to `TM-SSH-5` and `TM-CRYPTO-4` (`threat-model.md` sections 8 and 11).
- Agent-forwarding features, certificates and hardware-backed keys are non-goals
  ([`roadmap.md`](roadmap.md#8-v060-ssh-agent), #45).
- A supervisor and one worker per profile, at most 8 profiles; the supervisor binds the sockets and
  passes the listeners to the workers ([`ipc-contract.md`](ipc-contract.md) section 11).
- The `agent` table of the configuration file holds durations and switches and names no program,
  file path, host or URL, and the agent reads the file once, at start
  ([`cli-surface.md`](cli-surface.md) section 13, `TM-DISK-10`).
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

These are open. #72 leaves them to the issues that write the rest of this contract.

- **Sockets:** the path scheme of the default and scoped sockets (stable, predictable, within
  `sun_path`, printable by a `tyr ssh` command), how the supervisor binds them and passes them to
  workers, and the cap on scopes.
- **Configuration:** table and key names for scopes, selectors, include and exclude lists, host
  restrictions with `strict` or `best-effort`, and the CLI-only table of `Host` patterns; their
  validation and `config_invalid` cases (unknown folder, malformed fingerprint, scope with no key).
- **Protocol:** the identity list while the vault is locked (empty or failure), unknown extensions
  and the `query` extension (RFC 9987 sections 5.8 and 5.8.1), a second binding on one connection,
  and what a connection may still bind after a refused forwarding binding.
- **Signing:** the check of the signed data against the binding (4.3), per-key confirmation
  (`TM-SSH-4`) and the crates.
- **State:** the format, bound and locking of the learned-pairs file in `local-state.md`.
- **CLI:** the verbs of `tyr ssh` (list, public key, export directory, `ssh_config`, socket paths,
  host key fingerprint helper), their output and exit codes in `cli-surface.md`; file modes, name
  sanitising and deletion rules of the export.
- **Vault:** the SSH-key item in [`bitwarden-contracts.md`](bitwarden-contracts.md).
- **Follow-ups to draft after #51:** a marker on the item and allowed hosts, both stored in vault
  custom fields.

## 8. References

- [RFC 9987][rfc9987], Secure Shell (SSH) Agent Protocol.
- [`openssh-portable`][openssh]: `PROTOCOL.agent`, `sshconnect2.c`, `ssh-agent.c`, `auth2.c`,
  `auth2-pubkey.c`, `ssh_config(5)`, `sshd_config(5)`.
- [OpenSSH 8.9 release notes][openssh89].

[rfc9987]: https://www.rfc-editor.org/rfc/rfc9987
[openssh]: https://github.com/openssh/openssh-portable/tree/af9946577240b05808a4b0da27a791525c003b5e
[openssh89]: https://www.openssh.org/txt/release-8.9
