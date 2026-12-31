# Crate layout and boundary rules

## 1. Purpose, scope, and status

This document defines the Cargo workspace layout of `tyr` (`v0.1.0`, amended for `v0.3.0` and for
the agent move of `v0.4.0`): the
crate list, which crate may depend on which, the external-dependency rules, and the `arch-lint` rule
set that checks them. It was first written before any crate existed; the rule set below was copied
into `arch-lint.toml` by #12. Nothing is copied from `bitwarden/clients`, `bitwarden/sdk-internal`,
or `vaultwarden`.

Status: current through `v0.5.0` (the split of the agent, section 3, and `tyr agent`, section 7),
with what `v0.6.0` has added so far: `tyr-gui` (#285), in sections 3, 4, 5 and 7.
`v0.3.0` (#131) adds three crates (`tyr-generator`, `tyr-random`,
`tyr-cipher-json`), their edges and rules, and restates the CLI-side rule on seeds; #132 adds the
edge `tyr-prompt` to Vault and decides where `--stdin-json` is parsed; #152 adds one crate
(`tyr-blob`) and one edge (`tyr-keyring` to it); the sections below carry the result. The contexts
and the glossary are in [bounded-contexts.md](bounded-contexts.md).

`v0.4.0` (#44, designed in #191) moves Identity, Vault and their adapters to the agent side, takes
both contexts out of the CLI, and adds two crates (`tyr-config-file`, `tyr-key-bridge`). Sections 3
to 7 describe the layout after the three stories of the move (#194, #195, #196); section 4
records what held after each. #191 carried no code: each story changed `arch-lint.toml` and the
gates of `just lint` in the PR that changed the edges.

The layout was first validated on a stub workspace (section 8). The first real compile was the
walking skeleton (section 10), and the first real `arch-lint` run on real code was #12.

| Definition of Done line                                        | Section              |
| -------------------------------------------------------------- | -------------------- |
| Bounded contexts and ubiquitous language                       | `bounded-contexts.md` 2 to 5 |
| Crate list with allowed/forbidden dependency table             | 3, 4                 |
| `arch-lint` rules in a named, pinned `arch-lint-cli` version   | 7                    |
| `arch-lint-cli` can express the crate-to-crate rules (proof)   | 8, 9                 |
| Walking-skeleton issue drafted, filed by the coordinator       | 10                   |

## 2. Crate kinds and their rules

Layers are crates (epic #1): a layer rule is a dependency rule between crates, so Cargo itself
refuses a forbidden edge that is declared in a manifest.

| Kind        | What it is                                                                  | May do I/O |
| ----------- | --------------------------------------------------------------------------- | ---------- |
| Kernel      | Shared kernel: pure, no application crate, no use cases.                    | No         |
| Domain      | One per context: the pure model.                                            | No         |
| Application | One per context: use cases and the port traits the context needs.          | No         |
| Adapter     | Cut by technology, outside the contexts, implements ports of one or more.   | Yes        |
| Binary      | Composition root: wires adapters into ports, holds the glue between contexts. | Yes      |

- Contexts never depend on each other's crates, neither domain nor application.
- Domain crates never depend on application, adapter, or binary crates. Application crates never
  depend on adapters or binaries. Nothing depends on a binary.
- There is no general shared crate (`tyr-core`, `tyr-common`, `tyr-util`).
- No placeholder crates: a crate is created by the first issue that needs it (#3).

## 3. Workspace tree and crate list

Crates are grouped by context on disk. Directory names do not repeat the `tyr-` prefix. The
"side" is the process that links the crate. Until `v0.3.0` Identity, Vault and their adapters were
on the CLI side; `v0.4.0` moves them (#44, #191). The last column is the layout once the three
stories of the move have landed (#194, #195, #196); section 4 says what each story does.

| Path | Package | Kind | Side until `v0.3.0` | Side from `v0.4.0` | Purpose |
| :-- | :-- | :-- | :-- | :-- | :-- |
| `crates/kernel/cipherstring` | `tyr-cipherstring` | kernel | both | agent | key-free cipherstring format: parse, validate, serialize. The CLI holds no ciphertext from `v0.4.0` |
| `crates/kernel/crypto` | `tyr-crypto` | kernel | agent | agent | key types, KDF, user-key unwrap, decryption, HMAC for TOTP |
| `crates/kernel/otp` | `tyr-otp` | kernel | agent | agent | TOTP secret parsing and code formatting (the HMAC is `tyr-crypto`'s) |
| `crates/kernel/blob` | `tyr-blob` | kernel | agent | agent | the blob format of `bitwarden-contracts.md` section 22.6 (#152): a strict decode-only CBOR reader, the COSE_Key and COSE_Encrypt0 structures and their checks, the padding rule and the version 1 login content; pure, no `tyr-*` dependency and no primitive (AES-256-GCM is `tyr-crypto`'s) |
| `crates/kernel/generator` | `tyr-generator` | kernel | CLI | CLI | the password and passphrase generator of `cli-surface.md` section 3.17 (`v0.3.0`): pure, no `tyr-*` dependency, driven by an open-ended random byte source its caller supplies (a trait or closure, because rejection sampling cannot know how many bytes it needs), with the EFF large word list |
| `crates/kernel/uri-match` | `tyr-uri-match` | kernel | agent | agent | the URI match rules of `bitwarden-contracts.md` section 19 on plain text: base domain (Public Suffix List), host, starts with, exact, regular expression, never |
| `crates/kernel/uri-checksum` | `tyr-uri-checksum` | kernel | agent | agent | the checksum of a login URI (`bitwarden-contracts.md` section 21.18): base64 of SHA-256, computed and compared on plain text; no key and no `tyr-*` dependency (#220) |
| `crates/identity/domain` | `tyr-identity-domain` | domain | CLI | agent | Identity model |
| `crates/identity/app` | `tyr-identity` | application | CLI | agent | Identity use cases and ports |
| `crates/vault/domain` | `tyr-vault-domain` | domain | CLI | agent | Vault model, the zeroizing plaintext of a decrypted field, and the raw cipher: an opaque text newtype, with no JSON in the crate |
| `crates/vault/app` | `tyr-vault` | application | CLI | agent | Vault use cases and ports; from `v0.4.0` also the timing policy of the background sync (when the next sync is due, the debounce, the backoff), pure, on its clock port |
| `crates/keyring/domain` | `tyr-keyring-domain` | domain | agent | agent | Keyring model |
| `crates/keyring/app` | `tyr-keyring` | application | agent | agent | Keyring use cases and ports, among them the random-source port that serves encryption |
| `crates/adapters/api` | `tyr-api` | adapter | CLI | agent | Vaultwarden HTTP client (`ureq` with rustls and `aws-lc-rs`); implements Identity's server-access port and Vault's server access (`/sync`, the writes); cuts each cipher object of the `/sync` body out as raw text (`serde_json` with its `raw_value` feature) and reads no field of one. The only crate that opens a connection to the server; holds the notification client: WebSocket, SignalR framing and a MessagePack reader (section 6) |
| `crates/adapters/state-dir` | `tyr-state-dir` | adapter | none | agent | the state directory without what is in its files (`local-state.md` sections 2, 5 and 6): the location rule, the ownership and mode checks, the levels opened and created without following a link, the `lock` file and the profile names. It opens no state file for reading. `tyr-store` builds on it, and the supervisor links it and not `tyr-store` (#239); context-free |
| `crates/adapters/store` | `tyr-store` | adapter | CLI | agent | local disk state (`local-state.md`) and the state lock (`local-state.md` section 6); also Identity's device-identifier port and Vault's snapshot store. It writes and reads the raw ciphers of `vault.json` as opaque text and reads no field of one (`serde_json` with its `raw_value` feature). From `v0.4.0` it holds the cache in memory behind the snapshot-store port and writes it through (`state-store.md`, #193) |
| `crates/adapters/cipher-json` | `tyr-cipher-json` | adapter | CLI | agent | the one place for every JSON operation on a raw cipher (`v0.3.0`): reading its fields for the read view (`local-state.md` section 3); replacing fields and scanning strings for the write commands (#136 to #139, designed in #132). Implements a Vault port; uses `serde_json`. The wire names of a cipher (`bitwarden-contracts.md` section 9) are used in this crate and in `tyr-api` only |
| `crates/adapters/random` | `tyr-random` | adapter | both | both | fills a buffer from the OS random source (`getrandom`) and nothing else; context-free, no `tyr-*` dependency. The agent wires it into `tyr-keyring`'s random-source port (IVs and item keys), the CLI into `tyr-generator`; the sole OS random source for those two uses (`tyr-store`'s device-identifier code may keep its own `getrandom` call) |
| `crates/adapters/config-file` | `tyr-config-file` | adapter | (new) | both | the configuration file as both binaries need it (`v0.4.0`, #191): the path rule, the `TM-DISK-10` read, the size bound, the TOML parse, and the `agent` table with its `profile.<name>.agent` overrides (their keys, types, defaults and bounds, `cli-surface.md` sections 13 and 14, #66). It knows no key of the `cli` or `pinentry` tables or of a `profile.<name>.cli` table. Context-free, no `tyr-*` dependency |
| `crates/adapters/config` | `tyr-config` | adapter | CLI | CLI | the rest of the configuration file (`cli-surface.md` section 13): the `cli` and `pinentry` keys and the `profile.<name>.cli` overrides (#66), the view of every key for the `config` noun, format-preserving writes. From `v0.4.0` it reads through `tyr-config-file` |
| `crates/adapters/prompt` | `tyr-prompt` | adapter | CLI | CLI | asks the person: the master password, the TOTP code, and the password, the TOTP secret and the notes of a write (`cli-surface.md` section 5), on the terminal, on stdin, not at all, or through the configured pinentry (`pinentry-protocol.md`); the only crate that starts a child process, in its `pinentry` module; also the item picker on the controlling terminal (`cli-surface.md` section 6.1). Until `v0.3.0` it implemented a port of Identity and one of Vault; from `v0.4.0` it is context-free and `tyr-cli` calls it. From `v0.5.0` (#267) it takes the check of the program from `tyr-hardening` |
| `crates/adapters/ipc` | `tyr-ipc` | adapter | both | both | protocol types, framing, `hello`/versioning from `ipc-contract.md`, the secret wire types and zeroizing line buffers, the duration syntax of `cli-surface.md` section 4, the socket path rule, the socket safety check and, from `v0.5.0` (#267), the listening socket that the supervisor publishes (`ipc-contract.md` section 8.1); context-free. From `v0.4.0` its request and answer types are the CLI's whole model of an account, an item or a folder |
| `crates/adapters/hardening` | `tyr-hardening` | adapter | both | both | process hardening: core dumps off, no debugger attach, `mlock` and `MADV_DONTDUMP` of key pages (`TM-MEM-6`, `TM-MEM-7`, `TM-MEM-9`, `TM-MEM-10`, `TM-MEM-11`); from `v0.5.0` (#267) also the check of a program before it is started (`TM-ACTOR-8`), which `tyr-prompt` uses for the pinentry and the supervisor for the worker; also (#59) the new session of a directly started agent and, on macOS, `launch_activate_socket`; the only crate with `unsafe`; context-free |
| `crates/adapters/agent-client` | `tyr-agent-client` | adapter | CLI | CLI | until `v0.3.0`: implements Vault's decrypt and TOTP code ports and Identity's password-hash and key-handover ports over IPC. From `v0.4.0`: a typed client, one call per use-case request, over `tyr-ipc` only; it implements no port |
| `crates/adapters/key-bridge` | `tyr-key-bridge` | adapter | (new) | agent | joins Vault and Identity to Keyring inside the agent (`v0.4.0`, #191): it holds the resident slot (the `Keyring` with the user key of a worker's one profile) and its idle deadline, and implements on them the ports `tyr-agent-client` served over IPC: Vault's decrypt (blobs included), encrypt, URI match and TOTP code, Identity's password hash and key handover. Every use of the user key goes through it. No I/O, no runtime, no JSON |
| `crates/adapters/agent-server` | `tyr-agent-server` | adapter | agent | agent | serves one profile on an inherited listener and drives the use cases: until `v0.3.0` Keyring's; from `v0.4.0` those of all three contexts, each request on a blocking thread, and the tasks of the background sync. Generic over the ports: it never depends on an adapter that does I/O |
| `crates/bin/tyr` | `tyr-cli` (binary `tyr`) | binary | CLI | CLI | composition root of the CLI: flags, prompts, requests, rendering |
| `crates/bin/tyr-agent` | `tyr-agent` (binary `tyr-agent`) | binary | agent | agent | from `v0.5.0` the supervisor: flags, `config.toml`, hardening, logging, the runtime and the launcher of the worker processes. Until `v0.4.0` the one agent |

Since `v0.5.0` there are two more, the supervisor's library and the worker, besides
`tyr-state-dir` in the table above (#267).

| Path | Package | Kind | Purpose |
| :-- | :-- | :-- | :-- |
| `crates/adapters/supervisor` | `tyr-supervisor` | adapter | the relay, the profile table, the life of a worker, the start and `lock` (`ipc-contract.md` section 11), generic over how a worker is started |
| `crates/bin/tyr-agent-worker` | `tyr-agent-worker` (binary `tyr-agent-worker`) | binary | composition root of the agent of one profile: the agent wiring for `profiles/<name>/` only, on an inherited listener, with no `lock` and no configuration file |

That is 30 crates: the three of `v0.5.0`, one of #220 (`tyr-uri-checksum`), and 26 before it, of which
24 at `v0.3.0` (20 at `v0.2.0`, plus three of #131, plus `tyr-blob` of #152) and two of the agent
move, `tyr-config-file` and `tyr-key-bridge`, each created by the story that first needs it
(section 4).
`tyr-ipc` holds only the protocol types and framing; the message set, framing, socket path, and
lifecycle are `ipc-contract.md`'s.

### The split (`v0.5.0`)

Designed in #237 (`ipc-contract.md` section 11) and delivered by #238, #239 and #240. `tyr-agent`
is the supervisor; `tyr-agent-worker` is installed beside it, so the release archives,
`release-verify` and packages carry a third binary.

### The graphical client

One more crate, outside the count above: the graphical client of `v0.6.0` (epic #285). Its first
slice (#286) changes nothing of a vault. No release archive ships it: it is built from source or
with Nix, since gpui cannot be linked for the static musl targets, and whether it stays on gpui
and how it is packaged is the spike #291.

| Path | Package | Kind | Side | Purpose |
| :-- | :-- | :-- | :-- | :-- |
| `crates/bin/tyr-gui` | `tyr-gui` (library `tyr_gui`, binary `tyr-gui`) | binary | CLI | composition root of the graphical client, on gpui: a window that logs a profile in, unlocks it, shows its vault, locks it, syncs it and logs it out. Like `tyr-cli` it reaches an account through `tyr-agent-client` only |

Its library is in the layers of atomic design, each a module that uses only the ones before
it:

| Module | Layer | What is in it |
| :-- | :-- | :-- |
| `theme` | tokens | every colour and fixed size |
| `atoms` | one control | `Button`, `Divider`, `Icon`, `Label`, `TextInput` |
| `molecules` | a part of a form or a list | `FormField`, `SearchField`, `FieldRow`, `ListRow`, `Cursor`, `Notice`, `Select`, `TotpCode` |
| `organisms` | a region of a window | `Sidebar`, `ItemList`, `ItemDetail`, `Confirm`, and the forms: `SignInForm`, `UnlockForm` |
| `templates` | a window with nothing of an account in it | `Centered`, `Full` |
| `pages` | a template filled, and joined to the agent | `Shell`, `SignInPage`, `UnlockPage`, `VaultPage` |

Beside the layers, `backend` is what a page asks of the agent: the trait `Backend`, and
`AgentBackend`, which opens one connection of `tyr-agent-client` for each request, as each command
of `tyr` does. A request blocks, so a page sends it from a background thread. No atom, molecule or
organism talks to the agent or knows a type of `tyr-ipc`: each draws what it is given and reports
what the person did.

What the two clients must read alike is shared, and neither keeps a copy: the name of a profile
and the reading of `TYR_PROFILE` are `ProfileName` of `tyr-ipc`, and the check of a CA file path
and the detail of a refusal (`Detail`, a closed list for each code) are `tyr-agent-client`'s. The
words stay each client's own: `tyr` prints the ones it printed before, and a translation of
either is the spike #292. In `backend`, the ID of an item and the stamp of an account are types
of their own (`ItemId`, `AccountStamp`), so that neither is passed where the other is asked for.

**Work in progress.** What reaches the agent today is `status`, `account` and `profiles`, `sign-in`
with its second request for the code, `unlock`, `lock`, `sync` and `sign-out`, and the reads of the
vault: `item-list`, `folder-list`, `item-get` and `item-totp` (`ipc-contract.md` sections 6.4 to
6.16). Nothing is written: the forms that change an item or a folder and the generator are not in
this slice (#287, #288, #289). Every window says so in a `Notice`, which stays until the vault can
be changed.

- `Shell` asks the agent what the profile is and shows the page for it: the log-in, the unlock or
  the vault. The agent tells a client nothing by itself, so the shell asks again every 5 seconds
  and whenever a page says the profile changed (a log-in, an unlock, a lock, a sync, a log-out);
  `status` and `account` restart no idle timer. A page that still fits is kept, with what was
  typed in it. A form is also kept through an agent that does not answer, with the reason beside
  it; a vault is not: with no answer it is no longer shown as open.
- With no agent running, the window says so and offers to start one. The button runs
  `tyr agent start` with the `tyr` beside `tyr-gui`, found and checked as the pinentry is
  (`TM-ACTOR-8`), and waits for it. The `tyr` gets the environment of the window without the
  variables of the loader (`LD_LIBRARY_PATH`, every `DYLD_*`): `just gui` sets a loader path for
  the window alone, and the agent and its workers must not run with it (`TM-LEAK-5`). The press
  is the consent that typing the command is, and
  nothing else of the window starts the agent (`cli-surface.md` section 4). Whether the service
  manager or `tyr` starts the agent, and where it logs, is that command's to decide. Why a start
  failed stays on screen through the polls that still find no agent. The button is also over a form
  that is kept while no agent runs, and a press gives the focus back to the form. A page that
  finds no agent, a form that is sent or a vault asked for something, has the shell ask at once. It
  says so itself until the shell finds none either, and not after that: it would still say so after
  the start. An agent that runs and cannot be asked, one of another version, is not offered a start.
  `launcher` is the one file of the crate that starts a process (`no-child-process`, `TM-LEAK-5`).
- The profile is `TYR_PROFILE`, as for `tyr`, until a log-in names another in its form. A name
  that is no profile name is refused by the client, as section 6.1 asks: the variable at start
  (exit 2), the form before anything is sent. `default` typed in the form is no name, as the
  variable set to it is none. A log-in for a profile that is already logged in shows that
  profile.
- The shell asks `profiles` with every poll, at the same time as the session of the profile in use
  (section 6.6; it restarts no idle timer). Neither answer waits for the other, and one list at a
  time is on its way. Once the agent knows a profile, the shell lists them above the
  page: the name, the email and whether the profile is logged out, locked or unlocked, or that it
  cannot be read when the agent cannot use its state (section 6.6). The list stays above a profile
  an agent that runs cannot tell of, which is otherwise nowhere to leave. Choosing one makes it the
  profile in use. No page of the profile that is left is kept, nor what was copied from it, and an
  answer asked for before the choice is asked for again. The first row of the list is the log-in of
  one more account: a form that stays whatever the profile in use is, until its log-in or the choice
  of an account; it takes what was copied off the clipboard as another account does. A list that did
  not come from an agent that runs leaves the one on screen and is logged; when the agent answered
  for the profile all the same, that is told above the page. While no agent runs the list is not
  asked for: it waits for an answer that finds one.
- A profile that is unlocked is shown without its password, whichever was on screen before: the
  keys are the agent's, and `tyr --profile` reads that profile with no password either. The
  window asks for a master password only where the agent does, for a log-in and an unlock
  (`threat-model.md` section 6, `TM-ACTOR-5`).
- `SignInPage` names the server only when it was changed in the form, so that the agent keeps the
  CA file stored with it (`cli-surface.md` section 3.1, "Reuse"). The agent answers no CA file
  path (section 6.5), so the form cannot show the stored one: from the window it can be replaced,
  and is dropped only by a log-in that names another server.
- `UnlockPage` gives back the account stamp of the session it was made for (section 6.9), and
  empties the field of the password as it sends it (`TM-MEM-12`).
- On `VaultPage` a sync on its way holds back neither the lock nor the log-out (`TM-MEM-14`). A
  lock and a log-out forget at once what the page read of the vault, the list included, and take
  what was copied off the clipboard, whatever the agent answers and whenever it does: a sync that
  ends after that reads nothing of the vault. If the agent refused, the page says so and offers to
  read the vault again, from all its items: with none of the places there, a trash that cannot be
  read could not be left.
- `VaultPage` reads the vault when the person asks for something, never by a clock: every read
  restarts the idle timer of the agent (section 8.4), and a window left open must not keep a
  vault unlocked. The items are asked for when the page follows something done in the window
  (opening it, an unlock, a log-in), after a sync from the window, when the trash is opened or
  left, and when a place is chosen, or the button that asks again pressed, after the list did not
  come. A sync the agent runs by itself changes the `last sync` on screen and not the list.
- The timer of the shell reads nothing of the vault. A vault it finds unlocked from elsewhere
  gets a page that waits behind `Show the vault`. When the agent does not answer a poll, the
  vault page is kept out of sight, with its list and without the item it showed, its notes, its
  password and its code. It comes back with the answer that finds the same stamp unlocked, with
  no read.
- A vault page is for one stamp, as an unlock page is: another account under the profile gets
  another page, and nothing of the first stays on screen.
- A folder of the sidebar and the search field narrow the items already read, by the name of the
  folder and by what the name or the username holds, whatever its case; they are not the filters
  of `item-list`. `item-list` tells the folder of an item by its name, so two folders of one name
  are one entry of the sidebar.
- A `/` in the name of a folder puts it under another, which is how the Bitwarden clients write a
  folder in a folder; the vault has no other record of it. The sidebar draws every level as an
  entry, also one that no folder is named after (`a/b` alone is `b` under `a`), each folder
  followed by the ones under it. An entry shows its items and those of the folders under it. A
  name with an empty level (`a//b`) is one level, whole. No level folds yet (#290). The sidebar
  is built when a list comes, and the rows of the items when the list, the place or the search
  changes: a render builds neither.
- An item is asked for by its ID, in the view that decrypts no password. The password is asked for
  when the eye is pressed, and the verification code likewise; both leave the page when another
  item is chosen, when the place changes and after a sync. A code is shown for the seconds it
  still holds and is not renewed, since asking for the next one by a clock would restart the idle
  timer for as long as the item is on screen. A second press of the eye before the password came
  takes the first one back. An item that could not be read is not left chosen, so that a narrow
  window shows the items again.
- The vault has three columns: the places, the items and the item. A window narrower than 900
  pixels has room for two, and the item chosen takes the place of the items, with `Back` to
  return to them. One narrower than 600 shows one column at a time, and the places are reached
  from a button that names the one the items are of. The window is at least 420 by 480.
- Every control is reached with the keyboard. Tab stops at each of them, and once at the places
  and once at the items. In them Up and Down move from a row to the next, as far as the first and
  the last, and Enter or Space chooses the row they are on. That row is brought into view when the
  keyboard comes to the list and for each key the list answers, also one of a list too long to be
  built whole: the list answers the keys, not its rows (`molecules::Cursor`). A column that takes
  the place of the one a choice was made in takes the focus too: the items, the places, or `Back`,
  which is drawn as soon as an item is chosen and before it has come. The focus is moved with the
  choice: gpui draws no frame for a focus given when one is found lost. An open list of accounts
  takes the focus, on the account in use, and gives it back to the select when it closes, for a
  choice, Escape or Tab; a press on the select or outside the list closes it as well, and so does
  another page that takes the place of the one it was open over. The question before a log-out
  opens with the focus on `Cancel`, Escape cancels it, and a question that is cancelled gives the
  focus back to `Log out`. A value shown of an item is no stop of Tab: selecting it takes the
  pointer, and the username and the password have their buttons.
- The username and the password of the item shown have a button that copies them (`TM-LEAK-8`). The
  password is asked for then, unless it is shown, and is not shown for that. One that another client
  stored empty is told as empty, and the clipboard is left as it was. `clipboard` is the one
  file that puts a value of the vault on the clipboard: the only other write is the copy of a
  selection in a plain field, which holds what the person typed. It clears it 30 seconds later if it
  still holds the value, and at once for a lock, a log-out, another account, the form of one more
  account, the close of the window and the end of the program. Only the last copy is cleared, unless
  it may not have been taken, which is when the one before it can still be read: then whichever of
  them is there is cleared when the time of the first is over, and the page says that the value may
  not have been copied. Once a copy is cleared or seen to be gone nothing waits to clear it: the
  same text copied elsewhere later is left alone. All of it is best effort: a clipboard manager may
  have kept the value, a panic ends the process with no clear, and on Wayland gpui sets the
  clipboard only from a window in front and says nothing when it does not, so a clear that did not
  take is logged and tried again every second, for as long as the process lives. The verification
  code has no such button yet (#290).
- The username, the password while it is shown, the addresses and the folder of the item are
  shown texts: `TextInput::shown`, a field that nothing edits. A click selects in one, two
  select all of it, and the copy of a selection leaves the clipboard as a copied field does.
  A shown text takes no typing and no input method, and Tab does not stop at it. The name and
  the notes are plain text: a shown text is one line, and the notes wrap.
- Only the answer to the last list asked for is shown, and an answer for an item is dropped once
  the choice changed, also when the same item was chosen again since. The trash is another list of
  the agent, and the page keeps with a list which of the two it is: until the one of the place
  chosen comes, nothing is told of the other but its folders. The items say that they are being
  read or, when the list did not come, a button that reads the vault again stands in for them: an
  empty list would say that the place has none. The places stay, so that a trash that cannot be read
  is left for another. A list that does not come after a sync leaves the one on screen, which is of
  the same place.
- A value that is not UTF-8 is a damaged item and is not shown altered (section 6.2). Entries the
  agent could not decrypt are counted above the list (`skipped`, section 6.12); when no folder
  can be decrypted, `folder-list` is refused (section 6.16) and the items are shown with no
  folder.
- What the page holds of a SECRET is wiped when it is dropped (`TM-MEM-8`): the notes of the item, a
  password and a code. The copies made of a password on its way to the clipboard, by the page and by
  `clipboard`, are wiped the same way, the latter once the clipboard is cleared or a later copy is
  known to have taken their place; the views a render fills (`ItemView`, `TotpView`) are not
  `Clone`. What gpui draws is another matter: each render copies the notes, and a password or a code
  while it is shown, into text gpui holds and does not wipe. That is a limit the threat model
  records (`threat-model.md` section 4, "The window of `tyr-gui`"). A field that is emptied drops
  the line that was drawn of it at once.
- The binary takes `--help` and `--version` and nothing else, as `tyr-agent` does: any other
  argument is a usage error, exit 2, and no window opens.
- Like `tyr`, the binary turns core dumps off before anything else (`TM-MEM-11`) and prints one
  fixed line for a panic, never its message (`TM-LEAK-1`). It logs to stderr at the level of
  `TYR_LOG`, `warn` by default: where a panic was, at `debug`; a list of accounts that did not
  come; a `tyr` that could not be run or did not start the agent, by the kind of the error and
  with no path (`TM-LEAK-2`); an answer of the agent that was none; a clipboard that was not
  cleared. gpui writes to the `log` crate, which nothing here reads.
- A window that cannot open is said on stderr, with the reason gpui gives, and the process ends
  with 1: gpui only logs it, and nothing reads its log. No field exists at that point, so the
  reason holds nothing of an account.
- The messages are the client's own, chosen by the error code, its detail and what was asked: no
  typed value and no message of the agent is shown, and neither is the text of an error of the
  connection, which can hold a path. `unsupported` is a request the agent does not know or, for
  a log-in and an unlock, a key derivation it does not support; `not_logged_in` with
  `account_changed` is another account under the profile, and not a log-out; an agent of
  another version is told with `tyr agent restart`. An error under a field, or under a form,
  goes on in the next line where the window is narrow.
- The forms hold the fields of the requests they are for (`ipc-contract.md` sections 6.1, 6.7
  and 6.9).
- The icons are files of `crates/bin/tyr-gui/assets/icons`, taken unchanged from Lucide
  (`lucide-static` 1.96.0, <https://lucide.dev>) and compiled into the library. Their licence, ISC
  with MIT for the icons that come from Feather, is the `LICENSE` beside them. No icon, string or
  colour comes from a Bitwarden client.

gpui ships no text field, so `TextInput` is the crate's own. What a field holds decides what
leaves it. A plain one (a server, an email, the search) is copied as any text is and is read by
the input method. A concealed one, a password, draws one mask per grapheme, gives its text to
neither the clipboard nor the input method, and wipes its buffer on every edit (`TM-MEM-12`). The
code of a second factor is read on the screen and is a secret all the same: the input method
reads nothing back of it, and a copy of it leaves the clipboard as a copied value does. A shown
text is the same, and takes no typing. A field is one line: a line break that is typed, pasted or
composed is a space. What gpui keeps of a text it has drawn is not wiped, and neither is a value
on the clipboard: both are the limit `threat-model.md` section 4 records, and `TM-LEAK-8` says when
the clipboard is cleared.
The example `gallery` (`just gallery`) shows every component with made-up data.

It may depend on `tyr-agent-client`, `tyr-hardening` and `tyr-ipc`, and nothing else of the
workspace. Two tree gates of `just lint` keep the agent-side crates and the TLS stack out of it, as
they do for `tyr-cli`. `gpui`, `gpui_platform` and `unicode-segmentation` (the grapheme
boundaries of `TextInput`) are linked by this crate only; its tests turn on gpui's `test-support`,
which runs a window with no display. gpui links the system's graphics libraries, so the crate
cannot be built for the static musl targets of the release (`docs/release.md`).

## 4. Dependency table

Anything not listed is forbidden. In the table, "Identity", "Vault", and "Keyring" each mean both
the domain and the application crate of that context.

### Allowed edges

The table is the layout after #196, the last story of the move. "The move, story by story" below
records which rows were already final after #194 and what the others held until then.

| Crate | May depend on |
| :-- | :-- |
| `tyr-cipherstring` | nothing |
| `tyr-blob` | nothing |
| `tyr-otp` | nothing |
| `tyr-uri-match` | nothing |
| `tyr-uri-checksum` | nothing |
| `tyr-generator` | nothing |
| `tyr-random` | nothing |
| `tyr-crypto` | `tyr-cipherstring` |
| `tyr-identity-domain` | `tyr-cipherstring` |
| `tyr-vault-domain` | `tyr-cipherstring` |
| `tyr-keyring-domain` | `tyr-crypto`, `tyr-cipherstring` |
| `tyr-identity` | `tyr-identity-domain`, `tyr-cipherstring` |
| `tyr-vault` | `tyr-vault-domain`, `tyr-cipherstring`, `tyr-uri-checksum` |
| `tyr-cipher-json` | Vault, `tyr-cipherstring` |
| `tyr-keyring` | `tyr-keyring-domain`, `tyr-crypto`, `tyr-cipherstring`, `tyr-otp`, `tyr-uri-match`, `tyr-blob` |
| `tyr-api` | Identity, Vault, `tyr-cipherstring` |
| `tyr-state-dir` | nothing |
| `tyr-store` | Identity, Vault, `tyr-cipherstring`, `tyr-state-dir` |
| `tyr-config-file` | nothing |
| `tyr-config` | `tyr-config-file` |
| `tyr-prompt` | `tyr-hardening` |
| `tyr-ipc` | nothing |
| `tyr-hardening` | nothing |
| `tyr-agent-client` | `tyr-ipc` |
| `tyr-key-bridge` | Identity, Vault, Keyring, `tyr-cipherstring` |
| `tyr-agent-server` | `tyr-ipc`, Identity, Vault, Keyring, `tyr-key-bridge`, `tyr-cipherstring` |
| `tyr-supervisor` | `tyr-ipc`, `tyr-state-dir` |
| `tyr-cli` | `tyr-config`, `tyr-config-file`, `tyr-prompt`, `tyr-ipc`, `tyr-agent-client`, `tyr-hardening`, `tyr-generator`, `tyr-random` |
| `tyr-gui` | `tyr-agent-client`, `tyr-hardening`, `tyr-ipc` |
| `tyr-agent` | `tyr-supervisor`, `tyr-config-file`, `tyr-hardening`, `tyr-ipc` |
| `tyr-agent-worker` | Identity, Vault, Keyring, `tyr-agent-server`, `tyr-api`, `tyr-store`, `tyr-cipher-json`, `tyr-ipc`, `tyr-hardening`, `tyr-cipherstring`, `tyr-random` |

At `v0.4.0`, before the split, the table had 72 edges once Identity, Vault, and Keyring are
expanded to both crates. At `v0.3.0` it had 65. The move takes 17
away, all on the CLI side: `tyr-cli` loses its edges to Identity, Vault, `tyr-api`, `tyr-store`,
`tyr-cipher-json` and `tyr-cipherstring` (8), `tyr-agent-client` those to Identity, Vault and
`tyr-cipherstring` (5), and `tyr-prompt` those to Identity and Vault (4). It adds 23: `tyr-agent`
gains nine (Identity, Vault, `tyr-key-bridge`, `tyr-api`, `tyr-store`, `tyr-cipher-json`,
`tyr-config-file`), `tyr-agent-server` five (Identity, Vault, `tyr-key-bridge`), `tyr-key-bridge`
has seven, and `tyr-config` and `tyr-cli` gain one each (`tyr-config-file`). The history of the
earlier counts (52 on the stub, 53 for #92, 55 at `v0.2.0`, 65 at `v0.3.0`) is in the Git history of
this section; the stub workspace of section 8 had exactly the edges of the first table.

### The move, story by story

This is the record of the delivery; the interim rows and gates below hold in no release. `main`
built and passed acceptance after every story (D10 of #44), and no release was cut in between.
Each story removed the requests and the CLI-side edges it orphaned, and changed `arch-lint.toml`
and the gates of `just lint` in the same PR.

| Story | Crates it creates | Agent-side rows | CLI-side rows (`tyr-cli`, `tyr-agent-client`, `tyr-prompt`) |
| :-- | :-- | :-- | :-- |
| #194, the account commands and the sync | `tyr-key-bridge`, with the resident slot and Identity's two ports. `tyr-config-file`, by splitting `tyr-config`; if #194 moves the read of the configuration to #197, as its Definition of Done allows, #197 creates it | Final: the rows of `tyr-agent`, `tyr-agent-server` and `tyr-key-bridge` are those of the table (the edge to `tyr-config-file` with the crate) | The rows of `v0.3.0`, for the commands that have not moved. It removes what it orphans: the credential-prompt port of Identity goes, so `tyr-prompt` and `tyr-agent-client` can lose their edges to Identity |
| #195, the reads | none; `tyr-key-bridge` gains Vault's decrypt, URI match and TOTP code ports | unchanged | It removes what it orphans; nothing is required to go yet, because the writes still select and edit in the CLI |
| #196, the writes | none; `tyr-key-bridge` gains Vault's encrypt port | unchanged | Final: exactly the rows of the table. The item-secret input port of Vault goes, and with it the last edge to Vault |

The rows of `v0.3.0` that the CLI side keeps until then are:

| Crate | Row at `v0.3.0` |
| :-- | :-- |
| `tyr-prompt` | Identity, Vault |
| `tyr-agent-client` | `tyr-ipc`, Identity, Vault, `tyr-cipherstring` |
| `tyr-cli` | Identity, Vault, `tyr-api`, `tyr-store`, `tyr-config`, `tyr-prompt`, `tyr-ipc`, `tyr-agent-client`, `tyr-hardening`, `tyr-cipherstring`, `tyr-generator`, `tyr-random`, `tyr-cipher-json` |

The `cargo tree` gates of `just lint`, as they must read after each story. Every pattern ends in
a space before the closing quote, and that space stays: without it `^tyr-config` would also match
`tyr-config-file`, and `^tyr-keyring` would match `tyr-keyring-domain`.

At `v0.3.0`, for reference:

```text
! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^tyr-(blob|crypto|otp|uri-match|keyring|keyring-domain|agent-server) '
! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^ring '
! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^(psl|regex|regex-automata|regex-syntax|url) '
! cargo tree -p tyr-agent -e normal --locked --prefix none | grep -E '^(tyr-config|toml_edit|tyr-prompt) '
! cargo tree -p tyr-keyring -e normal --locked --prefix none | grep -E '^(getrandom|tyr-random) '
```

After #194, and unchanged by #195:

```text
! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^tyr-(blob|crypto|otp|uri-match|keyring|keyring-domain|agent-server|key-bridge) '
! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^ring '
! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^(psl|regex|regex-automata|regex-syntax|url) '
! cargo tree -p tyr-agent -e normal --locked --prefix none | grep -E '^(tyr-config|tyr-prompt|tyr-agent-client|tyr-generator|tracing-log|ring) '
! cargo tree -p tyr-agent-server -e normal --locked --prefix none | grep -E '^tyr-(api|store|cipher-json|config|config-file|prompt|agent-client|generator) '
! cargo tree -p tyr-key-bridge -e normal --locked --prefix none | grep -E '^(tyr-(api|store|cipher-json|config|config-file|ipc|agent-server|random)|tokio|serde_json|getrandom) '
! cargo tree -p tyr-keyring -e normal --locked --prefix none | grep -E '^(getrandom|tyr-random) '
```

After #196:

```text
! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^tyr-(blob|crypto|otp|uri-match|keyring|keyring-domain|agent-server|key-bridge|identity|identity-domain|vault|vault-domain|api|store|cipher-json) '
! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^(ring|ureq|rustls|rustls-webpki|webpki-roots|tungstenite|aws-lc-rs|aws-lc-sys) '
! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^(psl|regex|regex-automata|regex-syntax|url) '
! cargo tree -p tyr-agent -e normal --locked --prefix none | grep -E '^(tyr-config|tyr-prompt|tyr-agent-client|tyr-generator|tracing-log|ring) '
! cargo tree -p tyr-agent-server -e normal --locked --prefix none | grep -E '^tyr-(api|store|cipher-json|config|config-file|prompt|agent-client|generator) '
! cargo tree -p tyr-key-bridge -e normal --locked --prefix none | grep -E '^(tyr-(api|store|cipher-json|config|config-file|ipc|agent-server|random)|tokio|serde_json|getrandom) '
! cargo tree -p tyr-keyring -e normal --locked --prefix none | grep -E '^(getrandom|tyr-random) '
```

- **`tyr-cli`, first line.** #194 adds `key-bridge`. #195 adds each crate it orphans; none is
  required of it. #196 adds both contexts, `tyr-api`, `tyr-store` and `tyr-cipher-json`: the CLI
  opens no state file and sees no cipher object.
- **`tyr-cli`, second line.** After #196 it is the check that the CLI makes no request: it links
  no HTTP client and no TLS stack. Until then the CLI still links `rustls`, and only `ring` is
  refused (`TM-CRYPTO-6`).
- **`tyr-agent`.** `tyr-config` stays in the pattern for good: it is now the crate that knows the
  `cli` and `pinentry` keys. `toml_edit` leaves it with the story that creates `tyr-config-file`,
  because the agent then links a TOML parser; if that story is #197, the line after #194 still
  carries `toml_edit`. `tyr-agent-client` and `tyr-generator` are new in it, and `ring`, because
  from #194 the agent is the binary that links `rustls`. `tyr-cipher-json` is not in it: the rule
  that kept it out of the agent is replaced (section 5).
- **`tyr-agent-server`** (new). It reaches no adapter that does I/O and none of the CLI-side
  crates; only the binary wires them.
- **`tyr-key-bridge`** (new). The crate that holds the key slot has no I/O adapter, no socket, no
  runtime, no JSON parser and no random source beneath it.
- **`tyr-keyring`.** Unchanged.

### The item-secret prompts and the `--stdin-json` parser (#132)

This is the layout of `v0.3.0`; it held until #196.

- **The port.** `tyr-vault` declares an item-secret input port: it asks for the password, the TOTP
  secret or the notes of an item and answers with a zeroizing value, cancelled, not possible, or
  too long. `tyr-prompt` implements it beside Identity's credential-prompt port and reuses its
  terminal, line-stdin and pinentry code (the dialog texts are `pinentry-protocol.md` section 5.3).
  This is the allowed edge `tyr-prompt` to Vault (`tyr-vault-domain`, `tyr-vault`) of `v0.3.0`.
  `tyr-prompt` stayed the only crate that started a child process until `v0.5.0` (section 7 names
  the other three places: `tyr-agent`, `tyr-cli` and, from `v0.6.0`, `tyr-gui`), and the
  `no-child-process` and `http-in-api-only` rules were unchanged.
- **From `v0.4.0` both prompt ports go.** A use case that runs in the agent cannot ask the person:
  the CLI prompts first and the value arrives in the request. Identity's credential-prompt port
  goes with #194 and Vault's item-secret input port with #196; the use cases take the values as
  arguments. `tyr-prompt` keeps its code and exposes it as its own API, with no `tyr-*`
  dependency, and `tyr-cli` calls it. The context-free API that #132 rejected is right now for
  the reason it was wrong then: the use cases are no longer in the process that prompts.
- **Where `--stdin-json` is parsed.** In `tyr-cli`, the binary that owns the command line: the
  document is `tyr`'s own input shape (`cli-input.schema.json`), not a Bitwarden object, so no wire
  name of a cipher leaks, and `tyr-cipher-json` stays the crate for raw ciphers only. `tyr-prompt`
  is not chosen: reading a document is not asking a person, and it would pull a JSON parser into
  the crate that starts the child process. The parser is `serde_json`, already a dependency of the
  binary, and each secret string is copied out into a zeroizing value (`threat-model.md`
  `TM-MEM-12`). Unchanged by the move.

### The CLI after the move (#191)

- **No context on the CLI side.** After #196 nothing on the CLI side links Identity or Vault,
  domain or application. The CLI has no model of its own beside the protocol: the request and
  answer types of `tyr-ipc` are what it builds from flags and prompts and what it renders.
  `tyr-agent-client` turns each use-case request into one typed call and implements no port.
- **Validation.** The CLI checks its command line by syntax (what `clap` and `cli-surface.md`
  section 3 can decide without an account). Every rule of the model (a selector that matches
  nothing, a field that is too long, a folder that does not exist) is checked by the use case in
  the agent and comes back as an error of the request.
- **Secrets.** A secret of a request or an answer is a secret wire type of `tyr-ipc` (base64 on
  the wire, zeroizing in memory, `TM-MEM-12`); the CLI never holds one in a plain string.

### The agent after the move (#191)

- **`tyr-agent-worker`** (from `v0.5.0`; `tyr-agent` until then) builds the
  adapters (`tyr-api`, `tyr-store`, `tyr-cipher-json`, `tyr-random`, `tyr-key-bridge`), supplies
  the four ports that are glue between contexts (the access-token source, the account-key check,
  the clock and the sign-out cleanup, `bounded-contexts.md` section 2) and hands everything to
  `tyr-agent-server`. It hardens the process and protects the key pages as before.
- **`tyr-agent-server`** serves the socket and owns the tasks. It holds the entry of one profile,
  which a use case receives: it has no way to reach another profile. It
  runs each use-case request, and each run of the background sync, on a blocking thread (section
  6), and drives the use cases of
  Identity, Vault and Keyring through the ports it is given. It is generic over those ports: it
  links no adapter that does I/O, so the CLI tests and its own tests can give it fakes.
- **`tyr-key-bridge`** owns the resident slot and its idle deadline. `tyr-agent-server` asks it
  for the status, to lock and whether the deadline has passed; the use cases reach the key only
  through the ports it implements. Lock takes the slot's own mutex and nothing else, and that
  mutex is never held across a network or a disk call (`TM-MEM-14`): the bridge does no I/O, so
  this holds by construction. Each port call takes the key for that call; a lock between two
  calls makes the next one answer "locked".
- **The timing of the background sync** is a pure policy in `tyr-vault` on its clock port: given
  the time, the last outcome and what was asked (the timer, a notification, a command), it
  answers when the next sync runs. The values are `cli-surface.md`'s (#192).
- **The scheduler of `tyr-agent-server`** is a state machine over that policy (module
  `scheduler`): an event with the time goes in, at most one effect comes out. It owns which run is
  in flight and when the next one is due, and it reads no clock, waits for nothing and spawns
  nothing. A thin driver (module `background`) owns the task that waits, gives it the events and
  carries out the effects. The events and effects are listed in the module's documentation.
- **The settings** of the `agent` table are not a port of a context: `tyr-agent` reads them once,
  through `tyr-config-file`, and passes them to each worker as plain arguments.

### The agent split (`v0.5.0`)

The rows above are the layout after the split.

- **The worker** (`tyr-agent-worker`) wires what the one agent wired, for one profile. It reaches no
  `tyr-config` and no `tyr-config-file` and starts no child process, which a tree gate of
  `just lint` and its allow-list check. Its package owns `wiring.rs`, which the CLI tests and
  `tyr-agent-client`'s include with `#[path]`.
- **The supervisor** (`tyr-supervisor` and `tyr-agent`) holds no key and parses no secret field. It
  uses `tyr-ipc`, the `agent` module of `tyr-config-file` and `tyr-hardening`, and `tyr-state-dir`
  (#267), which holds the lock file, the directory checks and the migration. **Its binary links no
  network, TLS or HTTP crate and no `tyr-api`** (#237), which a tree gate of `just lint` checks on
  the binary, like the other gates: the supervisor process then contains no code of the kind the
  split is meant to contain.
- **`tyr-agent-server`** has no profile table and no block of slots: a worker has one profile. A
  worker's backend has no port that lists profiles or opens another name.

### Test-only edges

`tyr-agent-client` declares `tyr-agent-server`, `tyr-keyring` and `tyr-keyring-domain` under
`[dev-dependencies]` only, for `tests/real_agent.rs`, which drives the real agent in process. They
are not edges of the table above: no `src/` file of `tyr-agent-client` may use them, and `tyr-cli`
never sees them, because dev-dependencies do not reach dependants.

`tyr-cli` likewise declares `tyr-agent-server`, `tyr-keyring` and `tyr-keyring-domain` under
`[dev-dependencies]` only, for `tests/cli/harness.rs`, which holds the real agent that
`auth_login.rs`, `vault_unlock.rs`, `vault_lock.rs` and `vault_status.rs` run in process.
The same comment on each such `use`, and the same `cargo tree` gate, apply.

From #194 a real agent in process needs more than Keyring: the harness of `tyr-cli` (and
`tests/real_agent.rs`) composes one as the worker does, so the test-only edges grow to the
agent-side crates it wires: `tyr-agent-server`, `tyr-key-bridge`, Identity, Vault, Keyring,
`tyr-api`, `tyr-store`, `tyr-cipher-json`, `tyr-random` and `tyr-cipherstring`, all under
`[dev-dependencies]` only. A dev-dependency on the `tyr-agent` package is not allowed: nothing
depends on a binary. The harness therefore includes the wiring file of the binary,
`crates/bin/tyr-agent-worker/src/wiring.rs` (the package of the worker owns it since #238),
with `#[path]`, so its agent runs the four glue ports the binary runs; what `main.rs` composes
around it is covered by `tests/e2e/` and `just acceptance`.
The gates read `-e normal`, so none of these edges reaches them.

The harness of `tyr-cli` starts the supervisor library in process, with a launcher that runs each
worker as a thread (`tyr_agent_server::inherited`, wired by `wiring.rs`), so `tyr-cli` also
declares `tyr-supervisor` and `tyr-state-dir` under `[dev-dependencies]`.

The tests of `tyr-agent` declare `tyr-identity`, `tyr-identity-domain`, `tyr-keyring`, `tyr-store`,
`tyr-vault` and `tyr-vault-domain` under `[dev-dependencies]` only, to seed a state directory as a
worker reads it. Its allow-list names them; the tree gate of the binary reads `-e normal`.

`arch-lint` cannot guard these edges. Checked in a scratch copy with `arch-lint` 0.12.0: an
`// arch-lint: allow(allow-dep) reason="..."` comment on each such `use` in the test file passes;
an edge is reported once per crate, so that comment also hides a `src/` use of the same edge; and
narrowing the `tyr-agent-client` scope to `src/**` disables the check for the crate. Cargo (the
dev-dependency rule) and the `cargo tree` gate of Gap 1 are therefore the guard.

### Forbidden edges that carry the reasoning

Durable rules:

- **Nothing on the CLI side reaches `tyr-crypto`, Keyring, `tyr-agent-server` or
  `tyr-key-bridge`.** The user key cannot be linked into the CLI. Nothing on the CLI side reaches
  `tyr-blob` either: a blob cipher is opened only in the agent (#152). Nothing on the CLI side
  reaches `tyr-otp` either, so that the CLI never parses or decrypts a seed (D15 of `v0.3.0`: a
  seed typed for a write is in the CLI's memory on its way to the agent and is zeroized after
  sending; a stored seed is never decrypted for the CLI; the agent parses a typed one), nor
  `tyr-uri-match`, so that a URI is matched only in the agent (#47). Cargo manifests enforce it
  first, and `arch-lint` checks it. Unchanged by the move.
- **Nothing on the CLI side reaches `tyr-store`, `tyr-api` or `tyr-cipher-json`, nor Identity or
  Vault** (`v0.4.0`, D1 and D2 of #44; final with #196). The CLI opens no state file, makes no
  request and sees no cipher object; it links no HTTP client and no TLS stack. This is what
  `TM-DISK-9` asks of it.
- **Nothing on the agent side reaches `tyr-agent-client`, `tyr-prompt` or `tyr-generator`.** The
  agent is not a client of itself, asks nobody and starts no child process but the supervisor's
  workers (`TM-LEAK-5`), and
  generates nothing for the user: `--generate` runs in the CLI and the value arrives in the
  request.
- **Nothing on the agent side reaches `tyr-config`.** The crate that knows the `cli` and
  `pinentry` keys is not linked into the process that holds the user key. The agent reads the
  file through `tyr-config-file`, which knows the `agent` table only, and of that crate it uses
  the `agent` module only (`TM-DISK-10`). This replaces the rule of #48, "the agent reads no
  configuration file and never links the crate that does", which D7 of #44 removes.
- **A cipher object is parsed in `tyr-cipher-json` only, and no crate that touches the user key
  parses JSON.** `tyr-crypto` and Keyring are pure (section 6); `tyr-key-bridge`,
  `tyr-agent-server` and the `tyr-agent-worker` binary use no `serde_json`, and the first two cannot
  reach `tyr-cipher-json`, `tyr-api` or `tyr-store`. The key meets cipherstrings and plain values,
  never a server document. This replaces the rule of `v0.3.0`, "nothing on the agent side reaches
  `tyr-cipher-json`", which D2 of #44 removes: the agent now reads cipher objects, in one adapter
  that holds no key.
- **`tyr-agent-server` and `tyr-key-bridge` reach no adapter that does I/O.** Only the binary
  wires `tyr-api`, `tyr-store`, `tyr-cipher-json`, `tyr-config-file` and `tyr-random`.
- **`tyr-crypto` stays pure.** IVs and key bytes are arguments, supplied by its caller. The OS
  random bytes come from `tyr-random`: `tyr-keyring` declares a random-source port and
  `tyr-agent-worker`, the composition root of the agent of a profile, wires `tyr-random` into it.
  The CLI gets its random bytes the same way: `tyr-cli` wires `tyr-random` into `tyr-generator`.
  Section 6 needs no amendment for binaries: `getrandom` is used in `tyr-random` (and in
  `tyr-store`'s device-identifier code), an adapter.
- **Wire names are used in two places.** The names of a cipher's JSON fields are used only inside
  `tyr-api` and `tyr-cipher-json` (`bounded-contexts.md` section 5). `tyr-api` only cuts the cipher
  objects out of the `/sync` body and `tyr-store` only writes and reads them as opaque text; both
  need the `raw_value` feature of `serde_json`, and neither reads a field of a cipher.
- **Contexts never reach each other.** Cross-context needs are ports wired by adapters or
  binaries (`bounded-contexts.md` section 2). That all three contexts now run in one process
  changes nothing: Vault still reaches the key through a port, which `tyr-key-bridge` implements.
- **Domain crates never reach application or adapter crates; application crates never reach
  adapters or binaries; nothing depends on a binary.** This keeps the model pure and the wiring in
  one place.
- **`tyr-ipc` depends on nothing.** It is context-free so that both sides share one protocol
  definition without sharing a model.

The rule of `v0.1.0` that `v0.4.0` removes: "nothing on the agent side reaches `tyr-api`,
`tyr-store`, Identity, or Vault" (the agent had no network and no disk). Of the crates it named,
`tyr-prompt` and `tyr-agent-client` stay forbidden, in the durable rule above.

## 5. Process split

| Side | Crates linked from `v0.4.0` (after #196) | Binary |
| :-- | :-- | :-- |
| CLI | `tyr-cli`, `tyr-config`, `tyr-config-file`, `tyr-prompt`, `tyr-agent-client`, `tyr-generator`, `tyr-hardening`, `tyr-ipc`, `tyr-random` | `tyr` |
| Supervisor | `tyr-agent`, `tyr-supervisor`, `tyr-state-dir`, `tyr-config-file`, `tyr-hardening`, `tyr-ipc` | `tyr-agent` |
| Worker | `tyr-agent-worker`, Identity, Vault, Keyring, `tyr-agent-server`, `tyr-key-bridge`, `tyr-api`, `tyr-state-dir`, `tyr-store`, `tyr-cipher-json`, `tyr-crypto`, `tyr-blob`, `tyr-otp`, `tyr-uri-match`, `tyr-hardening`, `tyr-ipc`, `tyr-cipherstring`, `tyr-random` | `tyr-agent-worker` |

Shared by both: `tyr-ipc`, `tyr-hardening`, `tyr-random` and `tyr-config-file`. They are
context-free and depend on no `tyr-*` crate. `tyr-cipherstring` is no longer shared: the CLI
holds no ciphertext.

From `v0.6.0` the CLI side has a second binary, `tyr-gui` (#285, section 3), which links three of
the crates of the first row: `tyr-agent-client`, `tyr-hardening` and `tyr-ipc`. Every rule below
on what the CLI side never links binds it too, through its own allow-list and its two tree gates.

**From `v0.5.0` there are three sides** (#237): the CLI, unchanged; the supervisor; and the
worker. One rule is new and durable: **the supervisor side links no network, TLS or HTTP crate and
no `tyr-api`**, enforced by its allow-list and by a tree gate of its binary. The rules of the table
below that bind "the agent side" bind the worker and the supervisor alike.

Until `v0.3.0` the CLI side linked Identity, Vault, `tyr-api`, `tyr-store`, `tyr-cipher-json` and
`tyr-cipherstring` as well, and the agent side only Keyring, `tyr-agent-server`, the kernel crates
it needs, `tyr-hardening`, `tyr-ipc` and `tyr-random`.

Every rule on what a side links, with what checks it. "Tree gate" is the `cargo tree` gate of
`just lint` (section 4, "The move, story by story"); "allow-list" is the `[[allow-dep]]` block of
the crate in section 7.

| Rule | Class | Since | Enforced by |
| :-- | :-- | :-- | :-- |
| CLI side never links `tyr-crypto`, Keyring, `tyr-agent-server` | durable | `v0.1.0` | manifests, allow-list, tree gate of `tyr-cli` |
| CLI side never links `tyr-blob` | durable (#152: blobs are opened in the agent) | `v0.3.0` | the same |
| CLI side never links `tyr-uri-match` | durable (#47: URIs are matched in the agent) | `v0.2.0` | the same |
| CLI side never links `tyr-otp`, and never parses or decrypts a seed | durable (D15, `v0.3.0`; kept by the move: a typed seed still goes to the agent unparsed) | `v0.3.0` | the same |
| CLI side never links `tyr-key-bridge` | durable (it holds the key slot) | `v0.4.0`, #194 | the same |
| CLI side never links `tyr-store`, `tyr-state-dir`, `tyr-api`, `tyr-cipher-json` | durable (D1, D2 of #44; `tyr-state-dir` since #267) | `v0.4.0`, #196 | the same |
| CLI side never links Identity, Vault | durable (#191: the use cases run in the agent) | `v0.4.0`, #196 | the same |
| CLI side links no HTTP client and no TLS stack | durable (`TM-DISK-9`: it makes no request) | `v0.4.0`, #196 | tree gate of `tyr-cli` (`ureq`, `rustls` and the crates under it) |
| Agent side never links `tyr-agent-client`, `tyr-prompt`, `tyr-generator` | durable | `v0.1.0` (`tyr-generator`: `v0.3.0`) | manifests, allow-list, tree gates of `tyr-agent` and `tyr-agent-worker` |
| Agent side never links `tyr-config` | durable. Restated by #191: the crate is now the one that knows the `cli` and `pinentry` keys; the agent reads the file through `tyr-config-file` | `v0.2.0` (#48), restated `v0.4.0` | manifests, allow-list, tree gates of `tyr-agent` and `tyr-agent-worker`; the rule `agent-table-only` of section 7 |
| The crates that touch the key parse no JSON, and `tyr-agent-server` and `tyr-key-bridge` reach no adapter that does I/O | durable (#191); replaces "agent side never links `tyr-cipher-json`" | `v0.4.0`, #194 | allow-list, the rules `pure-core` and `no-json-beside-the-key` of section 7, tree gates of `tyr-agent-server` and `tyr-key-bridge` |
| Agent side never links `tyr-cipher-json` | removed by D2 of #44; replaced by the row above | `v0.3.0` to `v0.4.0` | no longer checked |
| Agent side never reads the configuration file | removed by D7 of #44; replaced by "never links `tyr-config`" above and by `TM-DISK-10` | `v0.2.0` to `v0.4.0` | no longer checked |
| Agent side never links `tyr-api`, `tyr-store`, Identity, Vault | `v0.1.0` only; removed by the move | `v0.1.0` to `v0.4.0` | no longer checked |

## 6. External dependency rules

- **Purity.** Kernel, domain, and application crates do no I/O: no `std::fs`, `std::net`,
  `std::os::unix::net`, `std::process`, `std::env`, and no async-runtime, I/O, argument-parsing,
  logging, JSON or HTTP-client crates. I/O lives in adapters and binaries. The deny list names the
  crates the walking skeleton (#23) chose: `tokio`, `rustix`, `clap`, `tracing`,
  `tracing-subscriber` and `serde_json`. A pure crate that needs raw JSON text has none: the raw
  cipher is an opaque string in `tyr-vault-domain` and every JSON operation on it is in
  `tyr-cipher-json` (`serde_json` there; `tyr-api` and `tyr-store` use its `raw_value` feature).
  `serde` and `thiserror` stay allowed in pure crates. The HTTP client is `ureq` (chosen by #34,
  with rustls and `aws-lc-rs`; `reqwest` and `hyper` stay on the deny list), and `rustls` and
  `getrandom` are on it as well: only adapters touch the network or the random source. The rule
  covers shipped code, the `src/` directory of each crate; files under a crate's `tests/` may use
  JSON and file access (the known-answer vector tests read `vectors.json`).
- **The HTTP client beside an async runtime (`v0.4.0`).** The HTTP client stays `ureq`, which
  blocks, and it now runs in the agent, whose socket is served on `tokio`. The use cases stay
  synchronous, as purity requires, and so does every adapter under them: `tyr-api`, `tyr-store`,
  `tyr-cipher-json`, `tyr-key-bridge` and `tyr-config-file` use no `tokio` (the rule
  `no-runtime-under-use-cases` of section 7). The runtime ends in `tyr-agent-server`: it runs each
  use-case request, and each run of the background sync, with `tokio::task::spawn_blocking`, as it
  already runs a key derivation, so a call to the server or to the disk never blocks a thread that
  serves the socket. Lock, the status and the idle timer do not go through such a thread behind
  another request (`TM-MEM-14`). A blocking thread is held for at most the bounds of `TM-NET-7`.
  An async HTTP client is not needed for this and `reqwest` and `hyper` stay on the deny list.
- **TLS.** `rustls` with `aws-lc-rs` and `webpki-roots`, in `tyr-api` only (`http-in-api-only`),
  as before; what changes is the side: the agent links them and the CLI no longer does
  (section 5).
- **The notification client (`v0.4.0`, #198).** It is **inside `tyr-api`**, which stays the
  only crate that opens a connection to the server: one set of roots, one extra CA file, one
  origin and redirect rule (`TM-NET-1` to `TM-NET-6`). It is `tungstenite` (blocking, the
  `handshake` feature only, no TLS feature) over our own `rustls` stream with `aws-lc-rs`, and a
  MessagePack reader of our own; `http-in-api-only` denies `tungstenite` elsewhere and the tree
  gate of `tyr-cli` keeps it out of the CLI. It implements Vault's port for the change signal,
  which carries no payload (`TM-NET-8`). `tyr-agent-server` owns the two state machines and, per
  profile, **one long-lived OS thread** (`std::thread`, not `spawn_blocking`) that holds the
  connection: a blocking task that never ends would stop the auto-advance of the paused clock in
  the tests, and the blocking pool is for bounded work. A close from another thread shuts the
  socket down and waits for nothing.
- **Crypto primitives.** Crates that implement cryptographic primitives may be imported only under
  `crates/kernel/` (`TM-CRYPTO-3` in [threat-model.md](threat-model.md): block-cipher modes, MACs,
  and KDFs are called from one crypto crate, and that crate is `tyr-crypto`). The list of primitive
  crates is owned by #6 (`TM-CRYPTO-1`, the closed allowlist). The rule below carries a provisional
  list taken from that allowlist's primitive rows (`pbkdf2`, `argon2`, `hkdf`, `aes`, `aes-gcm`,
  `cbc`, `hmac`, `sha2`, `sha1`) and is **replaced by #6's list** when it changes. `tyr-otp` is
  under `crates/kernel/` and uses no primitive crate: it parses secrets and formats codes from a
  digest the caller supplies. The HMAC for TOTP is in `tyr-crypto`, which uses `hmac` and `sha1`
  (HMAC-SHA1 for TOTP only, as the allowlist says). `tyr-uri-checksum` uses `sha2` for the digest of
  a URI, which takes no key.
- **`unsafe`.** `[workspace.lints.rust] unsafe_code = "forbid"` stays for every crate but one.
  `tyr-hardening` does not inherit the workspace lints: its own `[lints]` tables repeat them with
  `unsafe_code = "deny"` and add `clippy::undocumented_unsafe_blocks = "deny"`. Exactly six call
  sites carry `#[allow(unsafe_code)]` (one attribute per function) and a `// SAFETY:` comment:
  `rustix::mm::mlock`, `rustix::mm::madvise` (`Advice::LinuxDontDump`), on macOS
  `libc::ptrace(PT_DENY_ATTACH)`, and for the descriptors a worker inherits
  `BorrowedFd::borrow_raw`, `OwnedFd::from_raw_fd` and `CommandExt::pre_exec`.
  The rule `os-memory-in-hardening-only` denies `rustix::mm::**` and `libc::**` everywhere else
  (`TM-MEM-9`, `TM-MEM-10`). `libc` is a dependency of `tyr-hardening` on macOS only, pinned to the
  version of `Cargo.lock`.
  Since #238 `tyr-hardening` also holds the parent-death signal of Linux (`PR_SET_PDEATHSIG`),
  the check of the parent on Linux and macOS (neither with `unsafe`) and both ends of the passing
  of descriptors. The
  module that passes them prepares a `std::process::Command` that its caller starts; it starts
  none itself, so `no-child-process` lists the other files of the crate and not that one. A call
  site that needs `unsafe` lives in this crate, and the count above changes in the PR that adds it.
- `subtle`, `zeroize`, `base64ct`, `getrandom`, and the TLS crates are on the allowlist but are
  not primitives in this rule's sense; they are not in the deny list.
- Enforcing the allowlist as a whole (which crates may be used at all) is `cargo-deny`, owned by
  #3 and #12. This document adds no configuration for it.

## 7. `arch-lint` rule set

| Item | Value |
| :-- | :-- |
| Tool | `arch-lint-cli` **0.12.0** from crates.io |
| Repository | `ynishi/arch-lint` |
| Tag | `arch-lint-v0.12.0` (annotated tag object `68375510215a27ccd1e72ee76170fd98e66240e0`) |
| Commit the tag points to | `7bb1feac974ad31b7d60bec37c99a86cbb62aa45` |
| Licence | MIT OR Apache-2.0 |
| Builds with | Rust 1.88 or newer (installed here with `cargo` 1.100.1) |

How #12 uses it:

- Pin exactly `arch-lint-cli` 0.12.0. A later release may change the config syntax, so an upgrade
  re-runs the proof run of section 8.
- Copy the block below to `arch-lint.toml` at the workspace root and run `arch-lint check` from
  that root. The scope globs are relative to the analyzer root.
- Rule codes seen in the proof run: `ALD011` (`[[allow-dep]]`), `ALD009` (`[[acyclic]]`),
  `ALD001` (`[[restrict-use]]`).
- One scope per crate, one `[[allow-dep]]` per scope whose `to` is that crate's complete row from
  section 4 (`to = []` for "nothing"), one `[[acyclic]]` over all scopes, and two `[[restrict-use]]`
  blocks. The `[[restrict-use]]` blocks use `files` globs, one block per rule instead of one per
  crate; the proof run shows this does not disturb the `[[allow-dep]]` graph.
- `preset = "minimal"` with `no-unwrap-expect` disabled turns off the built-in code rules. Without
  it, the default `recommended` preset also runs the built-in code rules `AL001`, `AL002`,
  `AL003`, `AL005`, `AL006`, `AL007`, and `AL013` (the proof run saw `AL013`
  fire). #12 enables them: the shipped `arch-lint.toml` drops the `preset` and the
  `no-unwrap-expect` override from the block below, sets `fail_on = "warning"` and excludes
  `**/tests/**` from `no-sync-io`.
- An `// arch-lint: allow(...)` comment suppresses a report (the proof run confirmed it for
  `allow-dep`). `tools architecture check` of `jaoppb/tools` 0.5.0 has the rules `lint-exception`
  and `suppression-comment` that reject such suppressions; #12 may enable them.
- Every rule has a `message` that names the reason.
- **`v0.4.0` (#191).** The block below is the rule set after #196. Against the block of `v0.3.0`
  it adds the scopes and allow-lists of `tyr-config-file` and `tyr-key-bridge`, changes the
  allow-lists of `tyr-config`, `tyr-prompt`, `tyr-agent-client`, `tyr-agent-server`, `tyr-cli` and
  `tyr-agent`, adds the two new crates to the file lists of `http-in-api-only`, `no-child-process`
  and `os-memory-in-hardening-only`, and adds three `[[restrict-use]]` rules:
  `no-runtime-under-use-cases`, `no-json-beside-the-key` and `agent-table-only`. #194 applied all
  of it except the three CLI-side allow-lists (`tyr-prompt`, `tyr-agent-client`, `tyr-cli`), which
  kept their `v0.3.0` entries (section 4) until the story that orphaned each; #196 left them as
  written here. The block was not run on the stub of section 8; the stories run it on the
  repository.
- `agent-table-only` fixes the shape of `tyr-config-file`: two public modules and nothing public
  at the crate root. `tyr_config_file::agent` is the `agent` table, with the one call that reads
  the file for the agent (path, `TM-DISK-10` check, parse, the typed settings or the error);
  `tyr_config_file::file` is the path rule, the checked read and the parsed document, for
  `tyr-config`. The agent-side sources may use the first only.
- **The split (`v0.5.0`)** added the worker's and the descriptor module's exception above, the
  scopes and allow-lists of the supervisor's two packages and of the worker, and the rule
  `relay-reads-no-secret`. `no-child-process` excepts the pinentry module of `tyr-prompt` and the
  one module of `tyr-agent` that starts the worker, `crates/bin/tyr-agent/src/process.rs`
  (`TM-LEAK-5`).
- **`tyr-gui` (`v0.6.0`, #286)** added the scope `tyr-gui` and its allow-list (`tyr-agent-client`,
  `tyr-hardening`, `tyr-ipc`), and the sources of the crate to the file list of
  `no-child-process`, all but `crates/bin/tyr-gui/src/launcher.rs`: the one file of the window
  that starts a process, `tyr agent start` for its button (`TM-LEAK-5`, `TM-ACTOR-8`).

```toml
# arch-lint.toml for tyr (arch-lint-cli 0.12.0). Scope names are package names.
# Built-in code rules (the recommended preset) run too, and warnings fail the gate.
fail_on = "warning"

# Test code may block: it runs outside the async paths this rule protects.
[rules.no-sync-io]
exclude_files = ["**/tests/**"]

# One scope per crate.

[[scopes]]
name = "tyr-cipherstring"
paths = ["crates/kernel/cipherstring/**"]

[[scopes]]
name = "tyr-blob"
paths = ["crates/kernel/blob/**"]

[[scopes]]
name = "tyr-crypto"
paths = ["crates/kernel/crypto/**"]

[[scopes]]
name = "tyr-otp"
paths = ["crates/kernel/otp/**"]

[[scopes]]
name = "tyr-uri-checksum"
paths = ["crates/kernel/uri-checksum/**"]

[[scopes]]
name = "tyr-uri-match"
paths = ["crates/kernel/uri-match/**"]

[[scopes]]
name = "tyr-generator"
paths = ["crates/kernel/generator/**"]

[[scopes]]
name = "tyr-identity-domain"
paths = ["crates/identity/domain/**"]

[[scopes]]
name = "tyr-identity"
paths = ["crates/identity/app/**"]

[[scopes]]
name = "tyr-vault-domain"
paths = ["crates/vault/domain/**"]

[[scopes]]
name = "tyr-vault"
paths = ["crates/vault/app/**"]

[[scopes]]
name = "tyr-keyring-domain"
paths = ["crates/keyring/domain/**"]

[[scopes]]
name = "tyr-keyring"
paths = ["crates/keyring/app/**"]

[[scopes]]
name = "tyr-api"
paths = ["crates/adapters/api/**"]

[[scopes]]
name = "tyr-state-dir"
paths = ["crates/adapters/state-dir/**"]

[[scopes]]
name = "tyr-store"
paths = ["crates/adapters/store/**"]

[[scopes]]
name = "tyr-config-file"
paths = ["crates/adapters/config-file/**"]

[[scopes]]
name = "tyr-config"
paths = ["crates/adapters/config/**"]

[[scopes]]
name = "tyr-cipher-json"
paths = ["crates/adapters/cipher-json/**"]

[[scopes]]
name = "tyr-random"
paths = ["crates/adapters/random/**"]

[[scopes]]
name = "tyr-prompt"
paths = ["crates/adapters/prompt/**"]

[[scopes]]
name = "tyr-hardening"
paths = ["crates/adapters/hardening/**"]

[[scopes]]
name = "tyr-ipc"
paths = ["crates/adapters/ipc/**"]

[[scopes]]
name = "tyr-agent-client"
paths = ["crates/adapters/agent-client/**"]

[[scopes]]
name = "tyr-key-bridge"
paths = ["crates/adapters/key-bridge/**"]

[[scopes]]
name = "tyr-agent-server"
paths = ["crates/adapters/agent-server/**"]

[[scopes]]
name = "tyr-supervisor"
paths = ["crates/adapters/supervisor/**"]

[[scopes]]
name = "tyr-cli"
paths = ["crates/bin/tyr/**"]

[[scopes]]
name = "tyr-gui"
paths = ["crates/bin/tyr-gui/**"]

[[scopes]]
name = "tyr-agent"
paths = ["crates/bin/tyr-agent/**"]

[[scopes]]
name = "tyr-agent-worker"
paths = ["crates/bin/tyr-agent-worker/**"]

# One allow-list per crate: `to` is the complete list of crates it may depend on.

[[allow-dep]]
from = "tyr-cipherstring"
to = []
name = "allow-dep:tyr-cipherstring"

[[allow-dep]]
from = "tyr-blob"
to = []
name = "allow-dep:tyr-blob"

[[allow-dep]]
from = "tyr-crypto"
to = ["tyr-cipherstring"]
name = "allow-dep:tyr-crypto"

[[allow-dep]]
from = "tyr-otp"
to = []
name = "allow-dep:tyr-otp"

[[allow-dep]]
from = "tyr-uri-checksum"
to = []
name = "allow-dep:tyr-uri-checksum"

[[allow-dep]]
from = "tyr-uri-match"
to = []
name = "allow-dep:tyr-uri-match"

[[allow-dep]]
from = "tyr-generator"
to = []
name = "allow-dep:tyr-generator"

[[allow-dep]]
from = "tyr-cipher-json"
to = ["tyr-vault-domain", "tyr-vault", "tyr-cipherstring"]
name = "allow-dep:tyr-cipher-json"

[[allow-dep]]
from = "tyr-random"
to = []
name = "allow-dep:tyr-random"

[[allow-dep]]
from = "tyr-identity-domain"
to = ["tyr-cipherstring"]
name = "allow-dep:tyr-identity-domain"

[[allow-dep]]
from = "tyr-identity"
to = ["tyr-identity-domain", "tyr-cipherstring"]
name = "allow-dep:tyr-identity"

[[allow-dep]]
from = "tyr-vault-domain"
to = ["tyr-cipherstring"]
name = "allow-dep:tyr-vault-domain"

[[allow-dep]]
from = "tyr-vault"
to = ["tyr-vault-domain", "tyr-cipherstring", "tyr-uri-checksum"]
name = "allow-dep:tyr-vault"

[[allow-dep]]
from = "tyr-keyring-domain"
to = ["tyr-crypto", "tyr-cipherstring"]
name = "allow-dep:tyr-keyring-domain"

[[allow-dep]]
from = "tyr-keyring"
to = ["tyr-keyring-domain", "tyr-crypto", "tyr-cipherstring", "tyr-otp", "tyr-uri-match", "tyr-blob"]
name = "allow-dep:tyr-keyring"

[[allow-dep]]
from = "tyr-api"
to = ["tyr-identity-domain", "tyr-identity", "tyr-vault-domain", "tyr-vault", "tyr-cipherstring"]
name = "allow-dep:tyr-api"

[[allow-dep]]
from = "tyr-state-dir"
to = []
name = "allow-dep:tyr-state-dir"

[[allow-dep]]
from = "tyr-store"
to = ["tyr-identity-domain", "tyr-identity", "tyr-vault-domain", "tyr-vault", "tyr-cipherstring", "tyr-state-dir"]
name = "allow-dep:tyr-store"

[[allow-dep]]
from = "tyr-config-file"
to = []
name = "allow-dep:tyr-config-file"

[[allow-dep]]
from = "tyr-config"
to = ["tyr-config-file"]
name = "allow-dep:tyr-config"

[[allow-dep]]
from = "tyr-prompt"
to = ["tyr-hardening"]
name = "allow-dep:tyr-prompt"

[[allow-dep]]
from = "tyr-hardening"
to = []
name = "allow-dep:tyr-hardening"

[[allow-dep]]
from = "tyr-ipc"
to = []
name = "allow-dep:tyr-ipc"

[[allow-dep]]
from = "tyr-agent-client"
to = ["tyr-ipc"]
name = "allow-dep:tyr-agent-client"

[[allow-dep]]
from = "tyr-key-bridge"
to = ["tyr-identity-domain", "tyr-identity", "tyr-vault-domain", "tyr-vault", "tyr-keyring-domain", "tyr-keyring", "tyr-cipherstring"]
name = "allow-dep:tyr-key-bridge"

[[allow-dep]]
from = "tyr-agent-server"
to = ["tyr-ipc", "tyr-identity-domain", "tyr-identity", "tyr-vault-domain", "tyr-vault", "tyr-keyring-domain", "tyr-keyring", "tyr-key-bridge", "tyr-cipherstring"]
name = "allow-dep:tyr-agent-server"

[[allow-dep]]
from = "tyr-cli"
to = ["tyr-config", "tyr-config-file", "tyr-prompt", "tyr-ipc", "tyr-agent-client", "tyr-hardening", "tyr-generator", "tyr-random"]
name = "allow-dep:tyr-cli"

[[allow-dep]]
from = "tyr-gui"
to = ["tyr-agent-client", "tyr-hardening", "tyr-ipc"]
name = "allow-dep:tyr-gui"

# The last six are the tests', which seed a state directory as `tyr-store` writes it.
[[allow-dep]]
from = "tyr-agent"
to = ["tyr-supervisor", "tyr-config-file", "tyr-hardening", "tyr-ipc", "tyr-identity-domain", "tyr-identity", "tyr-keyring", "tyr-store", "tyr-vault-domain", "tyr-vault"]
name = "allow-dep:tyr-agent"

[[allow-dep]]
from = "tyr-agent-worker"
to = ["tyr-identity-domain", "tyr-identity", "tyr-vault-domain", "tyr-vault", "tyr-keyring-domain", "tyr-keyring", "tyr-agent-server", "tyr-api", "tyr-store", "tyr-cipher-json", "tyr-ipc", "tyr-hardening", "tyr-cipherstring", "tyr-random"]
name = "allow-dep:tyr-agent-worker"

[[allow-dep]]
from = "tyr-supervisor"
to = ["tyr-ipc", "tyr-state-dir"]
name = "allow-dep:tyr-supervisor"

# Backstop: with the allow-lists above, a cycle always also fires ALD011.
[[acyclic]]
severity = "error"

# Deny list from the walking skeleton (#23): the std I/O modules and the I/O, runtime, argument,
# logging and JSON crates it chose, the HTTP client (`ureq`, chosen by #34) and the TLS and random
# source crates. `serde` and `thiserror` are allowed in pure crates.
[[restrict-use]]
name = "pure-core"
files = ["crates/kernel/*/src/**", "crates/identity/*/src/**", "crates/vault/*/src/**", "crates/keyring/*/src/**"]
deny = ["std::fs::**", "std::net::**", "std::os::unix::net::**", "std::process::**", "std::env::**", "tokio::**", "rustix::**", "clap::**", "tracing::**", "tracing_subscriber::**", "serde_json::**", "reqwest::**", "hyper::**", "ureq::**", "rustls::**", "getrandom::**"]
message = "Kernel, domain, and application crates do no I/O; filesystem, network, process, environment, HTTP, async-runtime, argument, logging and JSON access belongs in adapters and binaries."

# Provisional list, replaced by #6's list (threat-model.md, TM-CRYPTO-1).
[[restrict-use]]
name = "crypto-in-kernel-only"
files = ["crates/identity/**", "crates/vault/**", "crates/keyring/**", "crates/adapters/**", "crates/bin/**"]
deny = ["pbkdf2::**", "argon2::**", "hkdf::**", "aes::**", "aes_gcm::**", "cbc::**", "hmac::**", "sha2::**", "sha1::**"]
message = "Cryptographic primitives may be imported only under crates/kernel/ (TM-CRYPTO-3); call them through tyr-crypto."

# The HTTP client and its TLS stack live in `tyr-api` only (#34).
[[restrict-use]]
name = "http-in-api-only"
files = ["crates/kernel/**", "crates/identity/**", "crates/vault/**", "crates/keyring/**", "crates/adapters/ipc/**", "crates/adapters/state-dir/**", "crates/adapters/store/**", "crates/adapters/cipher-json/**", "crates/adapters/prompt/**", "crates/adapters/agent-client/**", "crates/adapters/agent-server/**", "crates/adapters/supervisor/**", "crates/adapters/key-bridge/**", "crates/adapters/random/**", "crates/bin/**"]
deny = ["ureq::**", "rustls::**", "webpki_roots::**", "tungstenite::**"]
message = "The HTTP client and TLS stack may be used only in crates/adapters/api (TM-NET-1, TM-CRYPTO-6)."

# The child processes are the configured pinentry, in one module of `tyr-prompt` (TM-LEAK-5,
# TM-ACTOR-8; pinentry-protocol.md section 4), the workers of the supervisor, in one file of its
# binary (ipc-contract.md section 11.4), tyr-agent, systemctl and launchctl for `tyr agent`, in
# one file of tyr-cli (cli-surface.md section 3.31), and `tyr agent start` for the button of the
# window, in one file of tyr-gui. Every source file or directory is listed except those four: a
# new crate or file must be added here.
[[restrict-use]]
name = "no-child-process"
files = ["crates/kernel/**/src/**", "crates/identity/**/src/**", "crates/vault/**/src/**", "crates/keyring/**/src/**", "crates/bin/tyr/src/auth.rs", "crates/bin/tyr/src/cli.rs", "crates/bin/tyr/src/completion.rs", "crates/bin/tyr/src/config.rs", "crates/bin/tyr/src/error.rs", "crates/bin/tyr/src/folder.rs", "crates/bin/tyr/src/globals.rs", "crates/bin/tyr/src/item.rs", "crates/bin/tyr/src/item_create.rs", "crates/bin/tyr/src/item_delete.rs", "crates/bin/tyr/src/item_edit.rs", "crates/bin/tyr/src/item_input.rs", "crates/bin/tyr/src/item_repair.rs", "crates/bin/tyr/src/lib.rs", "crates/bin/tyr/src/list.rs", "crates/bin/tyr/src/lock.rs", "crates/bin/tyr/src/logging.rs", "crates/bin/tyr/src/main.rs", "crates/bin/tyr/src/man.rs", "crates/bin/tyr/src/model.rs", "crates/bin/tyr/src/output.rs", "crates/bin/tyr/src/panic.rs", "crates/bin/tyr/src/password.rs", "crates/bin/tyr/src/preflight.rs", "crates/bin/tyr/src/prompter.rs", "crates/bin/tyr/src/status.rs", "crates/bin/tyr/src/style.rs", "crates/bin/tyr/src/usage.rs", "crates/bin/tyr/src/vault.rs", "crates/bin/tyr/src/writes.rs", "crates/bin/tyr/src/agent/mod.rs", "crates/bin/tyr/src/agent/manager.rs", "crates/bin/tyr/src/agent/units.rs", "crates/bin/tyr-gui/src/atoms/**", "crates/bin/tyr-gui/src/molecules/**", "crates/bin/tyr-gui/src/organisms/**", "crates/bin/tyr-gui/src/templates/**", "crates/bin/tyr-gui/src/pages/**", "crates/bin/tyr-gui/src/backend/**", "crates/bin/tyr-gui/src/clipboard.rs", "crates/bin/tyr-gui/src/lib.rs", "crates/bin/tyr-gui/src/main.rs", "crates/bin/tyr-gui/src/theme.rs", "crates/bin/tyr-gui/examples/**", "crates/bin/tyr-agent/src/activation.rs", "crates/bin/tyr-agent/src/main.rs", "crates/bin/tyr-agent/src/settings.rs", "crates/bin/tyr-agent-worker/src/**", "crates/adapters/ipc/src/**", "crates/adapters/agent-server/src/**", "crates/adapters/supervisor/src/**", "crates/adapters/agent-client/src/**", "crates/adapters/state-dir/src/**", "crates/adapters/store/src/**", "crates/adapters/cipher-json/src/**", "crates/adapters/config-file/src/**", "crates/adapters/config/src/**", "crates/adapters/api/src/**", "crates/adapters/key-bridge/src/**", "crates/adapters/hardening/src/lib.rs", "crates/adapters/hardening/src/launchd.rs", "crates/adapters/hardening/src/pages.rs", "crates/adapters/hardening/src/program.rs", "crates/adapters/hardening/src/system.rs", "crates/adapters/hardening/src/tests.rs", "crates/adapters/random/src/**", "crates/adapters/prompt/src/lib.rs", "crates/adapters/prompt/src/line.rs", "crates/adapters/prompt/src/stdin.rs", "crates/adapters/prompt/src/terminal.rs"]
deny = ["std::process::Command", "std::process::Command::**", "std::process::Child", "std::process::Child::**", "tokio::process::**"]
message = "A child process may be started only by the pinentry module of tyr-prompt, the launcher of the supervisor, the process module of tyr agent and the launcher of tyr-gui (TM-LEAK-5, TM-ACTOR-8)."

# `unsafe` and the raw memory and process calls live in `tyr-hardening` only (TM-MEM-9,
# TM-MEM-10; crate-layout.md section 6).
[[restrict-use]]
name = "os-memory-in-hardening-only"
files = ["crates/kernel/**", "crates/identity/**", "crates/vault/**", "crates/keyring/**", "crates/adapters/ipc/**", "crates/adapters/state-dir/**", "crates/adapters/store/**", "crates/adapters/cipher-json/**", "crates/adapters/prompt/**", "crates/adapters/api/**", "crates/adapters/agent-client/**", "crates/adapters/agent-server/**", "crates/adapters/supervisor/**", "crates/adapters/key-bridge/**", "crates/adapters/random/**", "crates/bin/**"]
deny = ["rustix::mm::**", "libc::**"]
message = "Memory locking, madvise and raw libc calls may be used only in crates/adapters/hardening (TM-MEM-9, TM-MEM-10)."

# v0.4.0 (#191). The use cases are synchronous and so is every adapter under them: the async
# runtime ends in `tyr-agent-server`, which runs them on blocking threads (crate-layout.md
# section 6).
[[restrict-use]]
name = "no-runtime-under-use-cases"
files = ["crates/adapters/api/src/**", "crates/adapters/state-dir/src/**", "crates/adapters/store/src/**", "crates/adapters/cipher-json/src/**", "crates/adapters/key-bridge/src/**", "crates/adapters/config-file/src/**", "crates/adapters/config/src/**"]
deny = ["tokio::**"]
message = "The adapters under the use cases are synchronous; tyr-agent-server runs them on blocking threads (crate-layout.md section 6)."

# v0.4.0 (#191). The crates that touch the user key parse no JSON: server documents are parsed in
# `tyr-api`, `tyr-store` and `tyr-cipher-json`, and the key meets cipherstrings and plain values
# only. Keyring and the kernel are covered by `pure-core`. Replaces "the agent side never links
# tyr-cipher-json" (D2 of #44).
[[restrict-use]]
name = "no-json-beside-the-key"
files = ["crates/adapters/key-bridge/src/**", "crates/adapters/agent-server/src/**", "crates/bin/tyr-agent/src/**", "crates/bin/tyr-agent-worker/src/**"]
deny = ["serde_json::**"]
message = "No JSON is parsed beside the user key: server documents belong in tyr-api, tyr-store and tyr-cipher-json (threat-model.md section 8)."

# v0.4.0 (#197). The agent side reads the `agent` table only: `tyr_config_file::file` hands out the
# whole parsed document, `pinentry` included (TM-DISK-10). `tyr-config`, the crate that knows the
# `cli` and `pinentry` keys, is not linked into it at all (the tree gate of `just lint`).
[[restrict-use]]
name = "agent-table-only"
files = ["crates/bin/tyr-agent/**", "crates/bin/tyr-agent-worker/**", "crates/adapters/agent-server/**", "crates/adapters/key-bridge/**"]
deny = ["tyr_config_file::file::**", "tyr_config::**"]
message = "The agent reads the agent table only, through tyr_config_file::agent (TM-DISK-10); the pinentry settings never reach it."

# The relay is in the path of every master password: it reads the envelope of a request
# (`tyr_ipc::parse_route`) and holds no type that decodes a secret field (ipc-contract.md section
# 11.1; TM-MEM-12, TM-SOCK-7).
[[restrict-use]]
name = "relay-reads-no-secret"
files = ["crates/adapters/supervisor/src/**", "crates/bin/tyr-agent/src/**"]
deny = ["tyr_ipc::parse_request", "tyr_ipc::SecretBytes", "tyr_ipc::SecretText", "tyr_ipc::Unlock", "tyr_ipc::SignIn", "tyr_ipc::WriteRequest", "serde_json::**"]
message = "The supervisor parses the envelope of a request only and keeps no secret (ipc-contract.md section 11.1)."
```

## 8. Proof run

The proof run was not re-run for the split (#237, documents only).

"Confirmed" means the rule set above has actually run. It ran on a stub workspace in a directory
outside the repository; the stub and its scripts are not committed.

### Environment

| Item | Value |
| :-- | :-- |
| Date | 2026-12-12 |
| Platform | Linux x86_64 |
| Toolchain | `cargo` 1.100.1 (from the repository dev shell, `nix develop`) |
| Tool | `arch-lint 0.12.0` (`arch-lint --version`) |
| Stub | 17 crates at the paths of section 3, edition 2024, resolver 3, path dependencies exactly as section 4 allows, one `pub struct Marker;` per library, and one `use <dep>::Marker as _;` per allowed dependency |

Commands:

```text
nix develop -c cargo install --locked arch-lint-cli@0.12.0 --root <tmp>/tools
<tmp>/tools/bin/arch-lint --version
(cd <stub> && cargo check)                  # the stub compiles: Cargo accepts every edge
(cd <stub> && <tmp>/tools/bin/arch-lint check)
(cd <stub> && <tmp>/tools/bin/arch-lint graph)   # 52 edges
```

Nothing was added to `flake.nix`: packaging `arch-lint` in the dev shell belongs to #3.

Clean run: `arch-lint check` printed `Found 0 error(s), 0 warning(s), 0 info(s) in 17 file(s)` and
exited 0.

For each case below, one deliberate violation was planted (adding the path dependency to the stub
`Cargo.toml` where the tool needs it to resolve the reference), `arch-lint check` was run, and the
violation was removed. "Fires" means exit 1 with the rule code shown.

An important detail of what counts as a reference: a dependency edge is recorded from a path that
reaches an item of the other crate (`use tyr_crypto::Marker;`, an inline `tyr_crypto::Marker`, or
a path through an alias bound by `use`). A bare crate name does not reach a scope by itself.

### Results: dependency graph

| Case | Expected | Observed |
| :-- | :-- | :-- |
| Clean stub | exit 0 | exit 0, 0 findings |
| `tyr-cli` uses `tyr-crypto` | fires | fires `ALD011` |
| `tyr-cli` uses `tyr-keyring` | fires | fires `ALD011` |
| `tyr-cli` uses `tyr-agent-server` | fires | fires `ALD011` |
| `tyr-agent` uses `tyr-api` | fires | fires `ALD011` |
| `tyr-agent` uses `tyr-store` | fires | fires `ALD011` |
| `tyr-agent` uses `tyr-vault` | fires | fires `ALD011` |
| `tyr-cli` uses `tyr-otp` | fires | follows from the allow-list (the stub was not re-run for #92); the `cargo tree` gate of `just rust-lint` guards the manifest |
| `tyr-vault-domain` uses `tyr-identity-domain` (context to context) | fires | fires `ALD011` |
| `tyr-vault` uses `tyr-keyring` (application to application) | fires | fires `ALD011` |
| `tyr-identity-domain` uses `tyr-identity` (domain to application) | fires | fires `ALD011` and `ALD009` |
| `tyr-vault` uses `tyr-api` (application to adapter) | fires | fires `ALD011` and `ALD009` |
| `tyr-otp` uses `tyr-vault-domain` (kernel to domain) | fires | fires `ALD011` |
| `tyr-prompt` uses `tyr-store` (adapter to adapter) | fires | fires `ALD011` |
| `tyr-ipc` uses `tyr-identity` (context-free adapter) | fires | fires `ALD011` |
| `tyr-ipc` uses `tyr-cli` (library depends on a binary) | fires | fires `ALD011` and `ALD009` |
| `tyr-cipherstring` uses `tyr-crypto` (cycle) | fires | fires `ALD011` and `ALD009` |
| The same cycle with the `[[allow-dep]]` blocks removed | fires | fires `ALD009` alone |
| `// arch-lint: allow(allow-dep) reason="..."` above a forbidden edge | suppressed | suppressed, exit 0 |

The three cases "`tyr-agent` uses `tyr-api`", "uses `tyr-store`" and "uses `tyr-vault`" tested the
`v0.1.0` rule that `v0.4.0` removes; those edges are allowed now (section 4). The rule set of
`v0.4.0` was not run on the stub.

With the allow-lists present, a cycle always also fires `ALD011`, because the allowed graph is
acyclic. `[[acyclic]]` is a backstop that becomes load-bearing if the table is edited.

### Results: external dependency rules

| Case | Expected | Observed |
| :-- | :-- | :-- |
| `use std::fs::File;` in `tyr-vault` | fires | fires `ALD001` (`pure-core`) |
| inline `std::net::TcpStream::connect` in `tyr-vault` | fires | fires `ALD001` |
| `use std::os::unix::net::UnixStream;` in `tyr-otp` (kernel) | fires | fires `ALD001` |
| inline `std::env::var` in `tyr-identity-domain` | fires | fires `ALD001` |
| `use tokio::net::UnixListener;` in `tyr-keyring` | fires | fires `ALD001` |
| `use std::fs::File;` in `tyr-store` (adapter) | clean | exit 0 |
| `use std::env::args;` in `tyr-cli` (binary) | clean | exit 0 |
| `use sha2::Sha256;` in `tyr-api` | fires | fires `ALD001` (`crypto-in-kernel-only`) |
| `use aes::Aes256;` in `tyr-keyring` | fires | fires `ALD001` |
| `use argon2::Argon2;` in `tyr-agent` | fires | fires `ALD001` |
| inline `hkdf::Hkdf` path in `tyr-vault` | fires | fires `ALD001` |
| `use argon2::Argon2;` in `tyr-crypto` | clean | exit 0 |
| `use hmac::Hmac;` in `tyr-otp` | clean | exit 0 |

### Results: known limits

| Case | Expected from upstream docs | Observed |
| :-- | :-- | :-- |
| Forbidden dependency declared in `Cargo.toml`, never referenced | not seen | **not reported**, exit 0 |
| Bare `use tyr_crypto;` or `use tyr_crypto as c;` with no later use | not seen | **not reported**, exit 0 |
| `use tyr_crypto as c;` followed by `c::Marker` | followed | fires `ALD011` |
| `pub use tyr_crypto::Marker;` (re-export of an item) | not followed | **fires** `ALD011` |
| `pub use tyr_crypto as c;` (re-export of the bare crate) | not followed | **not reported**, exit 0 |
| `pub use std::fs::File;` | not followed | **fires** `ALD001` |
| Glob `use tyr_crypto::*;`, glob `use std::fs::*;`, glob `use sha2::*;` | not followed | **fires** (`ALD011`, `ALD001`, `ALD001`) |
| Type alias `type K = tyr_crypto::Marker;`, `pub type F = std::fs::File;` | not followed | **fires** (`ALD011`, `ALD001`) |
| Alias `use std::fs as f;` then `f::File::open`; `use std as s;` then `s::fs::read` | followed | fires `ALD001` |
| Path inside a `macro_rules!` body (`tyr_crypto::Marker`) | not followed | **not reported**, exit 0 |
| Path as a macro argument: `vec![tyr_crypto::Marker]`, `vec![std::fs::read("x")]`, `vec![sha2::Sha256::default()]` | not followed | **not reported**, exit 0 |
| `use` generated by a macro (`macro_rules! u { () => { use tyr_crypto::Marker as _; } }`) | not followed | **not reported**, exit 0 |
| `extern crate sha2;` in an adapter | not seen | **not reported**, exit 0 |

Where the observation differs from upstream's wording, the observed behaviour is what this
document relies on. The direct `pub use` of an item is reported; a re-export chain cannot hide an
edge because each crate's own source is checked.

## 9. Unenforced rules

The maintainer decided each rule that `arch-lint` cannot enforce. The decisions below are in the
refinement session's terms and were recorded after the proof run.

### Gap 1: edges that exist only in a manifest or as a bare crate name

`arch-lint` reads source references, not `Cargo.toml`. A forbidden dependency that is declared but
not referenced through an item path, a bare `use` of a crate, a re-export of a bare crate, and
`extern crate` are not reported (section 8).

Decision: this gap is **recorded as unenforced by `arch-lint`**.

- **Mechanism, first line:** Cargo manifests. A forbidden edge that is declared appears in a
  `Cargo.toml`; for the key-custody rule, nothing on the CLI side declares `tyr-crypto`.
- **Mechanism, second line (`just rust-lint`):** `cargo tree -p tyr-cli -e normal` must not list
  `tyr-blob`, `tyr-crypto`, `tyr-keyring`, `tyr-keyring-domain` or `tyr-agent-server`. It reads the
  resolved dependency graph, so it also catches a manifest-only edge, a bare crate name and the
  test-only edges of section 4. It fails when such a dependency is added to `tyr-cli` (shown in the
  PR of #32).
- **Mechanism, `v0.3.0` (#131):** the same gate, added by the implementing PR of the crates, also
  checks that `cargo tree -p tyr-agent -e normal` lists neither `tyr-generator` nor
  `tyr-cipher-json`, and that `cargo tree -p tyr-cli -e normal` still lists none of the crates
  above.
- **Mechanism, `v0.4.0` (#191):** the gates grow with the move: the table of section 4 ("The
  move, story by story") gives every pattern as it must read after #194, #195 and #196, for
  `tyr-cli`, `tyr-agent`, `tyr-agent-server`, `tyr-key-bridge` and `tyr-keyring`. They are the
  check of the manifest for the rules of section 5: `arch-lint` reads sources only.
- **Mechanism, candidate for #12:** a `cargo metadata` check of the workspace dependency graph
  against the table of section 4. The stub run confirmed that the data is available: `cargo
  metadata --no-deps` listed the 17 packages and exactly the 52 edges.
- **`jaoppb/tools` 0.5.0 was checked at the maintainer's request and does not close the gap.**
  `tools architecture check` has two manifest rules, `manifest-dependency` (a member dependency
  must be declared with `workspace = true`) and `manifest-version` (a workspace dependency needs
  an exact `=` version, a git one a `rev`). It has no crate-to-crate edge rule: its README says
  "Layering between crates and modules is not covered here: use arch-lint". Its `layers` setting
  scopes its struct-shape rules, not dependencies. Two of its rules are still useful to #12:
  `manifest-dependency` keeps dependency declarations in one place, and `lint-exception` and
  `suppression-comment` reject the `arch-lint` allow comments that section 8 showed to suppress a
  report.

### Gap 2: references inside macros

A path in a `macro_rules!` body, as a macro argument, or a `use` generated by a macro is not seen
by any rule, including the purity and crypto-confinement rules.

Decision: this gap is **recorded as unenforced**.

- For crate-to-crate edges the `cargo metadata` check of Gap 1 closes it: a macro still needs the
  dependency in the manifest.
- For purity and crypto-confinement the gap stays a review item. `cargo-deny` (#3, #12) is the
  crate-level backstop for the crypto allowlist.

### Gap 3: re-exports

Upstream lists `pub use` re-exports as not followed. Observed: a re-exported item path and a
re-exported standard-library item are reported; only a re-export of a bare crate name is missed.

Decision: **no extra mechanism**. The observation above is recorded, and the residual case is the
bare-crate case of Gap 1.

### Not enforced by `arch-lint` by design

- That a crate in the kernel, domain, or application kind lists no I/O crate in its manifest. The
  purity rule reads source references only; a manifest-level check is the same candidate as Gap 1.
- Naming of crates, modules, and types against the glossary. Review enforces it.

## 10. Walking skeleton

The first `v0.1.0` feature issue creates the Cargo workspace and the first real crates. It is
drafted by this issue and filed by the coordinator as a sub-issue of #4. The draft is
`/tmp/mil-tyr/walking-skeleton-issue.md`, outside the repository.

- **Scope:** a thin end-to-end slice. It creates the root `Cargo.toml` (workspace members,
  `workspace.package`, `workspace.dependencies`) and these crates: `tyr-ipc`,
  `tyr-agent-server`, `tyr-agent-client`, `tyr-keyring-domain`, `tyr-keyring` (locked state only;
  unlock arrives with a later issue that depends on #15), `tyr-agent`, and `tyr-cli`.
- **Behaviour:** the agent listens on the socket and answers `hello` and `status` as
  `ipc-contract.md` defines. The CLI connects, negotiates the version, and reports the status.
- **No placeholder crates:** the other ten crates are created by the issues that first need them.
- **Dependencies:** this issue (#14), #6 (socket permissions, peer checks, default idle timeout),
  and #7 (command name, output, exit codes). #5 is merged. Nothing from #15.
- It chooses the async runtime, error-handling, and serialization crates, and fixes the I/O and
  runtime names of the purity deny list.
- **Delivered by #23:** `tokio` (agent multi-thread, CLI current-thread), `serde`, `serde_json`,
  `thiserror`, `clap`, `rustix`, `tracing` and `tracing-subscriber`, each pinned exactly in
  `workspace.dependencies`. The deny list of section 7 was updated accordingly. Proof run on the
  real workspace (2026-12-13, `arch-lint 0.12.0`): the section 7 block copied to a temporary
  `arch-lint.toml` (not committed; `arch-lint.toml` is #12's) and `arch-lint check` run at the
  workspace root printed `Found 0 error(s), 0 warning(s), 0 info(s) in 17 file(s)` and exited 0;
  `cargo metadata --no-deps` shows only the edges of the table in section 4 that the seven
  crates reference.

## 11. Later milestones

Non-binding. Crates for the SSH agent and the differences of bitwarden.com are not specified
here. They are added by the issues that need them, each amending this document and the rule set
together.

The `v0.4.0` shift, which this section called the only planned change to the `v0.1.0` rules, is
delivered: sections 3 to 7 carry it (#191), and the stories #194, #195 and #196 applied it. The
notification client is in `tyr-api` (section 6, #198).

## 12. References

- Issues in `jaoppb/tyr`: epic #1, #2, #3 (no placeholder crate, `arch-lint` packaging), #4, #5,
  #6, #7, #12 (Rust gates), #14, #15, #16, #131 (`v0.3.0` crates and edges), #44 and #191 (the
  agent move of `v0.4.0`).
- [State store](state-store.md): JSON stays, with the cache held in the agent's memory.
- [CLI-to-agent IPC contract](ipc-contract.md): the CLI and agent split and the request set.
- [Threat model](threat-model.md): `TM-CRYPTO-1` to `TM-CRYPTO-3` and the crypto-crate allowlist.
- [Bounded contexts](bounded-contexts.md).
- `arch-lint` upstream at tag `arch-lint-v0.12.0` (`ynishi/arch-lint`):
  `docs/declarative-rules.md` (scopes, `[[allow-dep]]`, `[[acyclic]]`, `[[restrict-use]]`, "How
  scope paths resolve" and its limitations), `docs/configuration.md`, `docs/cli.md`; and the
  crates.io page of `arch-lint-cli` 0.12.0.
- `jaoppb/tools` tag `v0.5.0`: README section "Architecture (`[architecture]`)" and
  `docs/migrations/v0.5.0.md`.
- The Cargo Book, "Workspaces" chapter, for the workspace manifest terms.
- Eric Evans, *Domain-Driven Design* (2003), and Alistair Cockburn, "Hexagonal architecture".
