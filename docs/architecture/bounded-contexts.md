# Bounded contexts and ubiquitous language

## 1. Purpose, scope, and status

This document defines the bounded contexts of `tyr`, how they relate, and the ubiquitous language
that crate, module, and type names follow. It was written before any crate existed. It contains no
code and nothing is copied from `bitwarden/clients`, `bitwarden/sdk-internal`, or `vaultwarden`.
Crate names, paths, and dependency rules are in [crate-layout.md](crate-layout.md).

Status: current through `v0.5.0`. It follows the decisions of the parent epics (#1, #2): layers
are crates, a feature is organised by context, and the agent shipped in `v0.1.0` is minimal.
Amended for `v0.4.0` (#44, designed in #191): all three contexts are hosted by the agent, and the
CLI hosts none. The contexts themselves do not change. Amended for `v0.6.0` (#285): `tyr-gui`, a
second client, hosts none either.

In scope for `v0.1.0`: three contexts (Identity, Vault, Keyring), a shared kernel of three crates,
and the glossary. Out of scope: contexts for later milestones, the IPC protocol (#5, merged), the
CLI surface (#7), and the protocol and cryptographic definitions (#15).

| Definition of Done line                          | Section                  |
| ------------------------------------------------ | ------------------------ |
| Bounded contexts and ubiquitous language         | 2, 3, 4, 5, 6            |
| Crate list with allowed/forbidden dependencies   | `crate-layout.md` 3, 4   |
| `arch-lint` rules in a named, pinned version     | `crate-layout.md` 7      |
| Proof run that the rules can be expressed        | `crate-layout.md` 8      |
| Walking-skeleton issue drafted                   | `crate-layout.md` 10     |

## 2. Context map

A bounded context is the unit of a feature. Each context has one pure domain crate and one
application crate (its use cases and the port traits it needs). Technology lives in adapter
crates outside the contexts. Binaries are composition roots. The terms *port*, *adapter*, and
*composition root* are defined in [section 5](#5-ubiquitous-language).

```text
            Identity            Vault              Keyring
         (domain + app)     (domain + app)      (domain + app)
              |  ports            |  ports            |  ports
              v                   v                   v
        +--------------------- adapters ----------------------------+
        |  tyr-api  tyr-store  tyr-cipher-json  tyr-key-bridge       |
        |  tyr-random  tyr-config-file          tyr-agent-server     |
        +------------------------------------------------------------+
                                  ^
                        tyr-agent-worker (one agent process per account)
                                  |
                                  |  agent socket: use-case requests (tyr-ipc),
                                  |  relayed by tyr-agent, the supervisor (no context)
                                  |
               tyr-cli (CLI process)        tyr-gui (window process, from v0.6.0)
        tyr-agent-client  tyr-prompt  tyr-config  tyr-generator: no context
        (of these, tyr-gui links tyr-agent-client alone)

        Shared kernel, used by the layers above: tyr-cipherstring, tyr-crypto, tyr-otp,
        tyr-generator
```

Until `v0.3.0` the picture had two halves: Identity and Vault with `tyr-api`, `tyr-store`,
`tyr-prompt` and `tyr-agent-client` under `tyr-cli`, and Keyring with `tyr-agent-server` under
`tyr-agent`. From `v0.4.0` the agent composes all three contexts and the CLI is flags, prompts
and rendering over the protocol. From `v0.5.0` the composition is `tyr-agent-worker`'s, one
process per account, and `tyr-agent` is the supervisor that relays to it. From `v0.6.0` the socket
has a second client, `tyr-gui` (#285): pages and components over the same protocol.

Rules of the map:

- Contexts never depend on each other's crates, neither domain nor application. A context that
  needs something from another declares a port. A binary or an adapter supplies it.
- The shared kernel is the only code several contexts may import. It is pure and has no use
  cases. There is no general shared crate (`tyr-core`, `tyr-common`, `tyr-util`): a value that
  crosses a context boundary is a kernel type or a standard-library type.
- Adapters are cut by technology and may implement ports of several contexts.

Ports wired from outside, from `v0.4.0`. Every port is wired in the agent; the last column says
who did it until `v0.3.0`.

| Port (declared by)                 | Implemented by       | Glue                                         | Until `v0.3.0` |
| ---------------------------------- | -------------------- | -------------------------------------------- | -------------- |
| Decrypt, blobs included (Vault)    | `tyr-key-bridge`     | In process, on Keyring's use cases and the resident key | `tyr-agent-client`, over IPC (`decrypt`, `open-blob`) |
| Encrypt (Vault)                    | `tyr-key-bridge`     | In process; the IVs and item keys come from Keyring's random source | `tyr-agent-client`, over IPC (`encrypt`, `encrypt-compare`) |
| URI match (Vault)                  | `tyr-key-bridge`     | In process: the URIs are decrypted and matched inside Keyring | `tyr-agent-client`, over IPC (`match-uri`) |
| Item TOTP code source (Vault)      | `tyr-key-bridge`     | In process; the seed never leaves Keyring | `tyr-agent-client`, over IPC (`totp`) |
| Password hash (Identity)           | `tyr-key-bridge`     | In process: Keyring runs the KDF; the hash goes to the server and never to the CLI | `tyr-agent-client`, over IPC (`password-hash`) |
| Key handover (Identity)            | `tyr-key-bridge`     | In process: Keyring takes or drops the user key | `tyr-agent-client`, over IPC (`unlock`, `lock`) |
| Device identifiers (Identity)      | `tyr-store`          | Random UUID from the OS random source (`TM-ASSET-2`) | the same, in the CLI |
| Server access (Identity, Vault)    | `tyr-api`            | HTTP towards the Vaultwarden server | the same, in the CLI |
| Local state (Identity)             | `tyr-store`          | `account.json` and `session.json` (`local-state.md`) | the same, in the CLI |
| State lock (Identity)              | `tyr-store`          | What serialises the changes of the account's state; #193 restates it for the agent | the same, in the CLI |
| Snapshot store (Vault)             | `tyr-store`          | `vault.json`, the cache of raw ciphers, held in memory and written through (`local-state.md` section 3, `state-store.md`) | the same, in the CLI, read from the file on each command |
| Raw cipher reading and editing (Vault) | `tyr-cipher-json` | The read view derived from the raw ciphers; the field changes of a write | the same, in the CLI |
| Change signal (Vault)              | `tyr-api` (#198)           | The notification channel says "the vault changed" and nothing more (`TM-NET-8`) | did not exist |
| Random source (Keyring)            | `tyr-random`         | Wired by `tyr-agent-worker`: the IVs and item keys of an encryption | the same |
| Access-token source (Vault)        | `tyr-agent-worker`   | Hands Vault the token Identity holds, refreshing it through Identity's use case | `tyr-cli` |
| Account-key check (Vault)          | `tyr-agent-worker`   | Compares `profile.key` with the session's protected key | `tyr-cli` |
| Clock (Vault)                      | `tyr-agent-worker`   | The system clock: the time of the last sync, and the time the background-sync policy asks for | `tyr-cli` |
| Sign-out cleanup (Identity)        | `tyr-agent-worker`   | Deletes the cache through Vault's snapshot store; what else a sign-out stops, and in which order, is `local-state.md`'s (#193) | `tyr-cli` |

The last four rows are the pattern for any cross-context need: Vault declares that it needs an
access token, Identity owns how a token is obtained, and the composition root connects the two.
Neither context imports the other. From `v0.4.0` that root is the agent for all three contexts
(`tyr-agent-worker` from `v0.5.0`), so these four ports moved from `tyr-cli` (#194) and are
otherwise the same.

Two ports go, because a use case that runs in the agent cannot ask the person: the credential
prompt of Identity (with #194) and the item-secret input of Vault (with #196). The CLI prompts
through `tyr-prompt`, which is context-free from then on, and the values arrive as arguments of
the use case, carried by the use-case request (`crate-layout.md` section 4).

Where a need crosses from Vault or Identity to Keyring, the port stays, although all three now
run in one process: `tyr-key-bridge` implements it. That keeps the key behind one crate and the
use cases of Vault testable with a fake.

### Process hosting

| Context  | Until `v0.3.0` | From `v0.4.0`                                                     |
| -------- | -------------- | ----------------------------------------------------------------- |
| Identity | CLI            | agent: sign-in, sign-out, the tokens and their refresh, the account |
| Vault    | CLI            | agent: sync, the cache, selection, the read view, the writes, the background sync |
| Keyring  | agent          | agent                                                             |
| (none)   |                | CLI: flags, prompts, the generator, rendering                     |
| (none)   |                | from `v0.6.0`, `tyr-gui`: the window, its pages and the clipboard |

Until `v0.3.0` the agent decrypted and had no network and no disk, and the user key never existed
in the CLI (`ipc-contract.md`, #5). In `v0.4.0` sync, the tokens, the cache and the use cases of
Identity and Vault move into the agent and the CLI stops doing them (#44). Moving a context
changes where it is composed, not what it is: no use case changes its meaning, the ports between
the contexts stay ports, and the user key still never exists in the CLI. What changes is who
calls: a use case is started by a use-case request from the socket or by the background sync,
never by a command line.

`tyr-gui` (`v0.6.0`, #285) is hosted as the CLI is: it composes no context, a press in its window
becomes a use-case request on the socket, and the user key never exists in it. It adds no use
case and no port (`crate-layout.md` section 3, "The graphical client").

The move landed in three stories and `main` worked after each: #194 hosted Identity and the sync of
Vault in the agent, #195 the reads of Vault, #196 its writes. Until #196 the CLI still composed
the use cases of the commands that had not moved (`crate-layout.md` section 4).

## 3. The contexts

### Identity

Responsibility: knowing who the user is towards a server and proving it.

- Owns: server, account, device, sign-in with email, master password, and TOTP second factor,
  access and refresh tokens, KDF parameters, and the protected user key, all as received.
- Does not own: running a KDF (Keyring), keeping or using the user key (Keyring), the sync of
  vault data (Vault), how the master password is read from the user (`tyr-prompt`, #7), what is
  written to disk (`tyr-store`, #6).
- `v0.1.0` use cases: sign in, sign out, report the signed-in account, unlock (hand the master
  password and the protected key to the key's keeper).
- Ports it declares: server access for sign-in and token refresh, credential prompt, local state
  for the account and refresh token, password hash (a KDF result produced elsewhere), key handover
  (telling the key's keeper to take or drop the user key), sign-out cleanup (data to forget at
  sign-out; the composition root supplies it).
- From `v0.4.0` it is hosted by the agent. Sign-in takes the master password and, when the server
  asks, the TOTP code as arguments (the credential-prompt port goes); unlock takes the password
  only and reads the protected key from the session itself. It holds the access token and the
  refresh token in memory for as long as a session exists, across lock and the idle timeout (D5 of
  #44), and refreshes them for the background sync without a command.

### Vault

Responsibility: the user's encrypted data and how it is listed and read.

- Owns: sync, the encrypted snapshot, items (login items in `v0.1.0`), folders, list and get, and
  asking for the item TOTP code.
- Does not own: decryption (Keyring), tokens (Identity), HTTP (`tyr-api`), cache storage
  (`tyr-store`), computing the TOTP code (Keyring; the formats and formatting are `tyr-otp` in the
  kernel).
- `v0.1.0` use cases: sync, report the last sync, list items, list folders, get an item, get an
  item TOTP code, through a port that asks the agent.
- Ports it declares: server access for sync, a snapshot store, an account-key check, a clock,
  decrypt, the item TOTP code source (implemented by `tyr-agent-client` until `v0.3.0`), and an
  access-token source, and (`v0.3.0`) the reading of a raw cipher (`tyr-cipher-json`).
- From `v0.4.0` it is hosted by the agent, and what a command needs of the vault is a use case
  here: selection by name, id or URI, the filters, the read view, the candidates of the picker,
  and the writes (D2 and D3 of #44). It owns the **background sync**: one sync path for the
  timer, a notification and `tyr vault sync`, and the pure policy that says when the next one
  runs (the interval, the debounce and the minimum gap, the backoff) on its clock port. It
  declares one new port, the change signal, for the notification channel (#198, implemented by
  `tyr-api`). It keeps
  nothing decrypted between two requests (`TM-MEM-15`). The key ports (decrypt, encrypt, URI
  match, the TOTP code) are implemented in process by `tyr-key-bridge`.

### Keyring

Responsibility: custody of the user key and every operation that needs it.

- Owns: unlock, lock, the idle timeout, custody of the user key, every KDF run, decryption, and
  computing the item TOTP code from the encrypted secret (the seed never leaves the agent).
- Does not own: where the encrypted material comes from (until `v0.3.0` the CLI sent it; from
  `v0.4.0` Vault and Identity hand it over in process, through `tyr-key-bridge`), how the socket
  is served (`tyr-agent-server`), what the socket permissions are (#6).
- `v0.1.0` use cases: report status, unlock, lock, compute a password hash, decrypt, compute an
  item TOTP code.
- Ports it declares: a monotonic clock for the idle timeout and a wall clock (Unix seconds) for
  TOTP, and (`v0.3.0`) a random source for `encrypt` (`tyr-random`, wired by `tyr-agent`). Nothing
  else: the agent has no network and no disk in `v0.1.0`.
- The user key cannot be linked into the CLI: nothing on the CLI side depends on Keyring or on
  `tyr-crypto` (`crate-layout.md` section 4).
- From `v0.4.0` Keyring is still the only context that touches the user key, and it still has no
  network, no disk and no JSON: the agent gained those through Identity, Vault and their
  adapters, not through Keyring. Lock and the idle timeout are Keyring's alone and wait for
  nothing the other contexts do (`TM-MEM-14`).

## 4. Shared kernel

The kernel is the part of the model that several contexts must agree on. Each crate is pure,
has no application crate, and has no use cases.

| Crate              | Why it is shared                                                              |
| ------------------ | ----------------------------------------------------------------------------- |
| `tyr-cipherstring` | Every context carries encrypted values. The format is key-free: parse, validate, serialize. It let the CLI hold ciphertext without ever holding a key until `v0.3.0`; from `v0.4.0` the CLI holds no ciphertext and only the agent side links it. |
| `tyr-crypto`       | Key types, KDF, user-key unwrap, and decryption, in one crate so that primitives are called from one place (`TM-CRYPTO-3`). Only the agent side links it. |
| `tyr-generator`    | The password and passphrase generator (`cli-surface.md` section 3.17): pure, no `tyr-*` dependency, driven by a random byte source its caller supplies. Only the CLI side links it. |
| `tyr-otp`          | The item TOTP secret formats and the code formatting, from a digest the caller supplies (no primitive). The agent computes the code (`ipc-contract.md` section 2); Keyring links it. |

A kernel crate changes more slowly and for more reasons than a context crate, so it is kept
small. Adding a kernel crate needs an amendment of this document.

## 5. Ubiquitous language

The glossary defines `tyr`'s own domain terms. Each entry gives the Bitwarden wire name it maps to.
Wire names are used only inside `tyr-api` and `tyr-cipher-json`; everywhere else the `tyr` term is
used. The wire names in the table are indicative: #15 confirms them against the protocol. The
glossary is normative for crate, module, and type names.

Crypto terms get a one-line meaning here. The precise definition belongs to #15
(`bitwarden-contracts.md`), and no algorithm detail is repeated in this document.

| Term | Meaning | Owner | Wire name |
| :-- | :-- | :-- | :-- |
| Account | The user's identity on one server, identified by its email. | Identity | none |
| Server | The Vaultwarden instance that `tyr` talks to, identified by its base URL. | Identity | none |
| Device | This installation, known to the server by a locally generated identifier. | Identity | device (device identifier) |
| Sign-in | The act of authenticating an account to a server; the result is tokens. | Identity | login (the act) |
| Second factor | A second proof required at sign-in after the master password. | Identity | two-factor |
| TOTP (second factor) | A time-based one-time code used as the second factor at sign-in. | Identity | authenticator two-factor provider |
| Access token | A short-lived credential for server requests, kept in memory only: from `v0.4.0` the agent's, also while it is locked. | Identity | access token |
| Refresh token | A long-lived credential that obtains a new access token. | Identity | refresh token |
| Session | A signed-in account on this device: the tokens and the protected user key. It exists from sign-in to sign-out, whether the agent is locked or not. | Identity | none |
| KDF parameters | The algorithm and cost settings the server reports for deriving the master key. Precise definition: #15. | Identity | KDF type, iterations, memory, parallelism |
| Master password | The secret the user types. Never stored. | Identity | master password |
| Master password hash | A value derived from the master key and password that proves knowledge of the password to the server. Precise definition: #15. | Identity | master password hash |
| Master key | The key derived from the master password with the KDF parameters. Precise definition: #15. | Keyring | master key |
| Stretched master key | The master key expanded into the keys that unwrap the user key. Precise definition: #15. | Keyring | stretched master key |
| Protected user key | The user key as received from the server, encrypted under the stretched master key. | Identity | key (the account key field) |
| User key | The key that decrypts the vault. It lives in the agent only. | Keyring | user key |
| Item key | A per-item key, itself encrypted, when an item carries one. Precise definition: #15. | Keyring | cipher key |
| Cipherstring | A key-free, self-describing encrypted value: type, IV, ciphertext, and MAC. | Kernel | EncString |
| Vault | All of an account's items and folders. | Vault | vault |
| Snapshot | The encrypted vault as last synced, as the server returned it. | Vault | sync response |
| Raw cipher | One cipher object of the sync response, kept as the exact JSON text the server sent. An opaque text value in `tyr-vault-domain`; only `tyr-cipher-json` reads its fields. | Vault | cipher (the JSON object) |
| Read view | The personal login items, untrashed (or trashed, for `--trash`), derived on every read from the raw ciphers and never stored. | Vault | none |
| User id | The account's UUID, kept in the cache and sent by a create as the user it is encrypted for. | Vault | profile `id`, `encryptedFor` |
| State lock | The advisory lock on the `lock` file of the state directory that serialises the commands changing the account's state (`local-state.md` section 6). | Identity | none |
| Generated password | A password or passphrase made by `tyr password generate`; a secret that exists only on stdout. | Kernel (`tyr-generator`) | none |
| Sync | Fetching the current snapshot from the server. | Vault | sync |
| Background sync | A sync the agent starts by itself, from the timer or from a notification, whenever a session exists, locked or not. It is the same sync as `tyr vault sync`. | Vault | none |
| Notification channel | The connection the agent keeps to the server to learn that the vault changed. A notification only schedules a sync; it is optional, and the timer goes on without it. | Vault | named by #190 (`bitwarden-contracts.md`) |
| Use-case request | One request on the agent socket that asks the agent to run one use case for a command, and whose answer is what that command prints. From `v0.4.0` the socket carries nothing else. | Architecture | none |
| Item | One entry of the vault. The collective name for all item types. | Vault | cipher |
| Login item | The item type holding a username, a password, URIs, and optionally a TOTP secret. "Login" names only this item type. | Vault | login cipher |
| Folder | A user-defined group of items. | Vault | folder |
| Item TOTP secret | The seed stored in a login item to generate codes. | Vault | login TOTP field |
| Item TOTP code | The current one-time code generated from an item TOTP secret. | Vault | none |
| Locked | The agent holds no user key. It may still hold a session and use the network: locked means no key, not no traffic. | Keyring | none |
| Unlocked | The agent holds the user key. | Keyring | none |
| Idle timeout | The time without use after which the agent locks itself. Default value: #6. | Keyring | none |
| Agent | The long-lived process that holds the user key. From `v0.4.0` it also holds the session and the cache, talks to the server and runs every use case; it is the composition root of all three contexts. | Architecture | none |
| Port | A trait declared by a context for something it needs from outside. | Architecture | none |
| Adapter | A crate that implements ports with a specific technology. | Architecture | none |
| Composition root | A binary that wires adapters into ports and holds the glue between contexts. | Architecture | none |
| Kernel | The shared kernel: the pure crates several contexts import. | Architecture | none |

Naming rules that follow from the glossary:

- "Login" names only the item type. The act of authenticating is "sign-in"; the CLI command name
  is #7's.
- Types are named with the `tyr` term: `LoginItem`, `Snapshot`, `ProtectedUserKey`. A wire name
  such as `Cipher` or `EncString` appears only inside `tyr-api` and is converted at its border.
- The word "secret" in "item TOTP secret" is not a general term. Do not use it for keys.

## 6. Changing the language

- #7 (CLI nouns) and #15 (protocol terms) reference this glossary. If a term has to change, the
  PR that needs the change amends this document in the same PR and says so in its description.
- A new context, a new kernel crate, or a change of a context's ownership amends sections 2 to 4
  and `crate-layout.md` together.
- Later milestones add terms when their first issue needs them. Terms are never silently
  renamed: a rename updates the glossary row and every crate or type that carried the old name.
- The glossary is fixed before #7 and #15 finish, so some terms may be renamed in their PRs.

## 7. References

- Issues in `jaoppb/tyr`: epic #1, #2, #3, #5, #6, #7, #12, #14, #15, #16, #131; for `v0.4.0`,
  epic #44 and #191.
- [CLI-to-agent IPC contract](ipc-contract.md) (#5): the process split and the request set.
- [Threat model](threat-model.md) (#6): `TM-CRYPTO-3`, the crypto-crate allowlist, and what may be
  stored on disk.
- [Crate layout](crate-layout.md): crates, dependency rules, and `arch-lint`.
- Eric Evans, *Domain-Driven Design* (2003): bounded context, context map, shared kernel, and
  ubiquitous language.
- Alistair Cockburn, "Hexagonal architecture" (ports and adapters).
