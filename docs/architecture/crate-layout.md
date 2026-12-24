# Crate layout and boundary rules

## 1. Purpose, scope, and status

This document defines the Cargo workspace layout of `tyr` (`v0.1.0`, amended for `v0.3.0`): the
crate list, which crate may depend on which, the external-dependency rules, and the `arch-lint` rule
set that checks them. It was first written before any crate existed; the rule set below was copied
into `arch-lint.toml` by #12. Nothing is copied from `bitwarden/clients`, `bitwarden/sdk-internal`,
or `vaultwarden`.

Status: current through `v0.3.0`. `v0.3.0` (#131) adds three crates (`tyr-generator`, `tyr-random`,
`tyr-cipher-json`), their edges and rules, and restates the CLI-side rule on seeds; #132 adds the
edge `tyr-prompt` to Vault and decides where `--stdin-json` is parsed; #152 adds one crate
(`tyr-blob`) and one edge (`tyr-keyring` to it); the sections below carry the result. The contexts
and the glossary are in [bounded-contexts.md](bounded-contexts.md).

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
"side" is the process that links the crate in `v0.1.0`.

| Path | Package | Kind | Side in `v0.1.0` | Purpose |
| :-- | :-- | :-- | :-- | :-- |
| `crates/kernel/cipherstring` | `tyr-cipherstring` | kernel | both | key-free cipherstring format: parse, validate, serialize |
| `crates/kernel/crypto` | `tyr-crypto` | kernel | agent | key types, KDF, user-key unwrap, decryption, HMAC for TOTP |
| `crates/kernel/otp` | `tyr-otp` | kernel | agent | TOTP secret parsing and code formatting (the HMAC is `tyr-crypto`'s) |
| `crates/kernel/blob` | `tyr-blob` | kernel | agent | the blob format of `bitwarden-contracts.md` section 22.6 (#152): a strict decode-only CBOR reader, the COSE_Key and COSE_Encrypt0 structures and their checks, the padding rule and the version 1 login content; pure, no `tyr-*` dependency and no primitive (AES-256-GCM is `tyr-crypto`'s) |
| `crates/kernel/generator` | `tyr-generator` | kernel | CLI | the password and passphrase generator of `cli-surface.md` section 3.17 (`v0.3.0`): pure, no `tyr-*` dependency, driven by an open-ended random byte source its caller supplies (a trait or closure, because rejection sampling cannot know how many bytes it needs), with the EFF large word list |
| `crates/kernel/uri-match` | `tyr-uri-match` | kernel | agent | the URI match rules of `bitwarden-contracts.md` section 19 on plain text: base domain (Public Suffix List), host, starts with, exact, regular expression, never |
| `crates/kernel/uri-checksum` | `tyr-uri-checksum` | kernel | CLI | the checksum of a login URI (`bitwarden-contracts.md` section 21.18): base64 of SHA-256, computed and compared on plain text; no key and no `tyr-*` dependency (#220) |
| `crates/identity/domain` | `tyr-identity-domain` | domain | CLI | Identity model |
| `crates/identity/app` | `tyr-identity` | application | CLI | Identity use cases and ports |
| `crates/vault/domain` | `tyr-vault-domain` | domain | CLI | Vault model, the zeroizing plaintext of a decrypted field, and the raw cipher: an opaque text newtype, with no JSON in the crate |
| `crates/vault/app` | `tyr-vault` | application | CLI | Vault use cases and ports |
| `crates/keyring/domain` | `tyr-keyring-domain` | domain | agent | Keyring model |
| `crates/keyring/app` | `tyr-keyring` | application | agent | Keyring use cases and ports, among them the random-source port that serves `encrypt` (`ipc-contract.md` section 6.9) |
| `crates/adapters/api` | `tyr-api` | adapter | CLI | Vaultwarden HTTP client (`ureq` with rustls and `aws-lc-rs`); implements Identity's server-access port and Vault's server access (`/sync`); cuts each cipher object of the `/sync` body out as raw text (`serde_json` with its `raw_value` feature) and reads no field of one |
| `crates/adapters/store` | `tyr-store` | adapter | CLI | local disk state (`local-state.md`) and the state lock (`local-state.md` section 6); also Identity's device-identifier port and Vault's snapshot store. It writes and reads the raw ciphers of `vault.json` as opaque text and reads no field of one (`serde_json` with its `raw_value` feature) |
| `crates/adapters/cipher-json` | `tyr-cipher-json` | adapter | CLI | the one place for every JSON operation on a raw cipher (`v0.3.0`): reading its fields for the read view (`local-state.md` section 3); replacing fields and scanning strings for the write commands (#136 to #139, designed in #132). Implements a Vault port; uses `serde_json`. The wire names of a cipher (`bitwarden-contracts.md` section 9) are used in this crate and in `tyr-api` only |
| `crates/adapters/random` | `tyr-random` | adapter | both | fills a buffer from the OS random source (`getrandom`) and nothing else; context-free, no `tyr-*` dependency. The agent wires it into `tyr-keyring`'s random-source port (IVs and item keys of `encrypt`), the CLI into `tyr-generator`; the sole OS random source for those two uses (`tyr-store`'s device-identifier code may keep its own `getrandom` call) |
| `crates/adapters/config` | `tyr-config` | adapter | CLI | the user-edited configuration file (`cli-surface.md` section 13): path, the `TM-DISK-10` read rule, the known keys, format-preserving writes; no `tyr-*` dependency |
| `crates/adapters/prompt` | `tyr-prompt` | adapter | CLI | implements Identity's credential-prompt port and, from `v0.3.0`, Vault's item-secret input port (the password, the TOTP secret and the notes of a write, `cli-surface.md` section 5): terminal, stdin, none and the configured pinentry (`pinentry-protocol.md`), the code shared between the two ports; the only crate that starts a child process, in its `pinentry` module; also the item picker on the controlling terminal (`cli-surface.md` section 6.1, no new edge or dependency) |
| `crates/adapters/ipc` | `tyr-ipc` | adapter | both | protocol types, framing, `hello`/versioning from `ipc-contract.md`, the secret wire types and zeroizing line buffers, the duration syntax of `cli-surface.md` section 4, the socket path rule and the socket safety check; context-free |
| `crates/adapters/hardening` | `tyr-hardening` | adapter | both | process hardening: core dumps off, no debugger attach, `mlock` and `MADV_DONTDUMP` of key pages (`TM-MEM-6`, `TM-MEM-7`, `TM-MEM-9`, `TM-MEM-10`, `TM-MEM-11`); the only crate with `unsafe`; context-free |
| `crates/adapters/agent-client` | `tyr-agent-client` | adapter | CLI | implements Vault's decrypt and TOTP code ports and Identity's password-hash and key-handover ports over IPC |
| `crates/adapters/agent-server` | `tyr-agent-server` | adapter | agent | serves the socket and drives Keyring use cases |
| `crates/bin/tyr` | `tyr-cli` (binary `tyr`) | binary | CLI | composition root |
| `crates/bin/tyr-agent` | `tyr-agent` (binary `tyr-agent`) | binary | agent | composition root |

That is 25 crates (20 at `v0.2.0`, plus three, plus `tyr-blob` of #152, plus `tyr-uri-checksum` of
issue #220); #132 adds none. `tyr-agent` is
the minimal agent that `v0.1.0` ships; its split of work with the CLI is `ipc-contract.md`
section 2. `tyr-ipc` holds only the protocol types and framing; the message set, framing, socket
path, and lifecycle are owned by #5.

## 4. Dependency table

Anything not listed is forbidden. In the table, "Identity", "Vault", and "Keyring" each mean both
the domain and the application crate of that context.

### Allowed edges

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
| `tyr-store` | Identity, Vault, `tyr-cipherstring` |
| `tyr-config` | nothing |
| `tyr-prompt` | Identity, Vault |
| `tyr-ipc` | nothing |
| `tyr-hardening` | nothing |
| `tyr-agent-client` | `tyr-ipc`, Identity, Vault, `tyr-cipherstring` |
| `tyr-agent-server` | `tyr-ipc`, Keyring, `tyr-cipherstring` |
| `tyr-cli` | Identity, Vault, `tyr-api`, `tyr-store`, `tyr-config`, `tyr-prompt`, `tyr-ipc`, `tyr-agent-client`, `tyr-hardening`, `tyr-cipherstring`, `tyr-generator`, `tyr-random`, `tyr-cipher-json` |
| `tyr-agent` | Keyring, `tyr-agent-server`, `tyr-ipc`, `tyr-crypto`, `tyr-hardening`, `tyr-cipherstring`, `tyr-random` |

The table has 66 edges once Identity, Vault, and Keyring are expanded to both crates, counted from
the table itself. `v0.3.0` adds nine: `tyr-prompt` to the two Vault crates (#132, "The item-secret
prompts" below) and seven of #131: `tyr-cli` to `tyr-generator`, to `tyr-random` and to
`tyr-cipher-json`; `tyr-agent` to `tyr-random`; and `tyr-cipher-json` to the two Vault crates and to
`tyr-cipherstring`. #152 adds one, `tyr-keyring` to `tyr-blob`, and #220 one, `tyr-vault` to
`tyr-uri-checksum`. The 55 edges before it are what the
table said at `v0.2.0`; the figure of 53 below was written for #92 (which moved `tyr-otp` to the
agent side: it removed `tyr-vault` to `tyr-otp` and `tyr-cli` to `tyr-otp` and added `tyr-keyring`
to `tyr-otp`) and was not kept in step by the later edges to `tyr-uri-match` and `tyr-config`. The
stub workspace of section 8 had exactly the edges of the earlier table, and `arch-lint graph`
reported 52 edges for it before `tyr-hardening` (#33) added two; the stub was not re-run for the 53
edges of #92, whose rule set `just lint` checks on the repository.

### The item-secret prompts and the `--stdin-json` parser (#132)

- **The port.** `tyr-vault` declares an item-secret input port: it asks for the password, the TOTP
  secret or the notes of an item and answers with a zeroizing value, cancelled, not possible, or
  too long. `tyr-prompt` implements it beside Identity's credential-prompt port and reuses its
  terminal, line-stdin and pinentry code (the dialog texts are `pinentry-protocol.md` section 5.3).
  This is the new allowed edge `tyr-prompt` to Vault (`tyr-vault-domain`, `tyr-vault`), the rule
  text of the `[[allow-dep]]` block of `tyr-prompt` in section 7. A context-free API of `tyr-prompt`
  was rejected: the port keeps the Vault use cases testable with a fake and the wire between the
  contexts a port, as for every other adapter. `tyr-prompt` stays the only crate that starts a
  child process, and the `no-child-process` and `http-in-api-only` rules are unchanged.
- **Where `--stdin-json` is parsed.** In `tyr-cli`, the binary that owns the command line: the
  document is `tyr`'s own input shape (`cli-input.schema.json`), not a Bitwarden object, so no wire
  name of a cipher leaks, and `tyr-cipher-json` stays the crate for raw ciphers only. `tyr-prompt`
  is not chosen: reading a document is not asking a person, and it would pull a JSON parser into
  the crate that starts the child process. The parser is `serde_json`, already a dependency of the
  binary, and each secret string is copied out into a zeroizing value (`threat-model.md`
  `TM-MEM-12`).
- `arch-lint.toml` was not edited by #132; #137, the story that writes the code, applied the
  `[[allow-dep]]` change above (`tyr-prompt` to `tyr-vault-domain` and `tyr-vault`). The counts in
  section 8 stay those of the stub, which was not re-run.

### Test-only edges

`tyr-agent-client` declares `tyr-agent-server`, `tyr-keyring` and `tyr-keyring-domain` under
`[dev-dependencies]` only, for `tests/real_agent.rs`, which drives the real agent in process. They
are not edges of the table above: no `src/` file of `tyr-agent-client` may use them, and `tyr-cli`
never sees them, because dev-dependencies do not reach dependants.

`tyr-cli` likewise declares `tyr-agent-server`, `tyr-keyring` and `tyr-keyring-domain` under
`[dev-dependencies]` only, for `tests/cli/harness.rs`, which holds the real agent that
`auth_login.rs`, `vault_unlock.rs`, `vault_lock.rs` and `vault_status.rs` run in process.
The same comment on each such `use`, and the same `cargo tree` gate, apply.

`arch-lint` cannot guard these three edges. Checked in a scratch copy with `arch-lint` 0.12.0: an
`// arch-lint: allow(allow-dep) reason="..."` comment on each such `use` in the test file passes;
an edge is reported once per crate, so that comment also hides a `src/` use of the same edge; and
narrowing the `tyr-agent-client` scope to `src/**` disables the check for the crate. Cargo (the
dev-dependency rule) and the `cargo tree` gate of Gap 1 are therefore the guard.

### Forbidden edges that carry the reasoning

Durable rules:

- **Nothing on the CLI side reaches `tyr-crypto`, Keyring, or `tyr-agent-server`.** The user key
  cannot be linked into the CLI. Nothing on the CLI side reaches `tyr-blob` either: a blob cipher is
  opened only in the agent (#152). Nothing on the CLI side reaches `tyr-otp` either, so that the CLI
  never parses or decrypts a seed (restated for `v0.3.0` by D15: a seed typed for a write is in the
  CLI's memory on its way to `encrypt` and is zeroized after sending; a stored seed is never
  decrypted for the CLI; the agent parses a typed one, `ipc-contract.md` section 6.9; revisit with
  `v0.4.0`), nor `tyr-uri-match`, so that a decrypted URI never exists there (#47). Cargo manifests
  enforce it first, and `arch-lint` checks it.
- **Nothing on the agent side reaches `tyr-generator` or `tyr-cipher-json`.** The agent generates
  nothing for the user and never sees a cipher object; it receives plaintext values and
  cipherstrings only (`ipc-contract.md` sections 6.6 and 6.9).
- **`tyr-crypto` stays pure.** IVs and key bytes are arguments, supplied by its caller. The OS
  random bytes come from `tyr-random`: `tyr-keyring` declares a random-source port and `tyr-agent`,
  the composition root of the agent, wires `tyr-random` into it. The CLI gets its random bytes the
  same way: `tyr-cli` wires `tyr-random` into `tyr-generator`. Section 6 needs no amendment for
  binaries: `getrandom` is used in `tyr-random` (and in `tyr-store`'s device-identifier code), an
  adapter.
- **Wire names are used in two places.** The names of a cipher's JSON fields are used only inside
  `tyr-api` and `tyr-cipher-json` (`bounded-contexts.md` section 5). `tyr-api` only cuts the cipher
  objects out of the `/sync` body and `tyr-store` only writes and reads them as opaque text; both
  need the `raw_value` feature of `serde_json`, and neither reads a field of a cipher.
- **Contexts never reach each other.** Cross-context needs are ports wired by adapters or
  binaries (`bounded-contexts.md` section 2).
- **Domain crates never reach application or adapter crates; application crates never reach
  adapters or binaries; nothing depends on a binary.** This keeps the model pure and the wiring in
  one place.
- **`tyr-ipc` depends on nothing.** It is context-free so that both sides share one protocol
  definition without sharing a model.

Rules that hold in `v0.1.0` only, and that the `v0.4.0` epic relaxes (sync, tokens, and the cache
move into the agent):

- **Nothing on the agent side reaches `tyr-api`, `tyr-store`, `tyr-prompt`, `tyr-agent-client`,
  Identity, or Vault.** The agent has no network and no disk in `v0.1.0`.

## 5. Process split

| Side  | Crates linked in `v0.1.0` | Binary |
| :-- | :-- | :-- |
| CLI   | `tyr-cli`, Identity, Vault, `tyr-api`, `tyr-store`, `tyr-config`, `tyr-prompt`, `tyr-agent-client`, `tyr-hardening`, `tyr-ipc`, `tyr-cipherstring`, `tyr-generator`, `tyr-random`, `tyr-cipher-json` | `tyr` |
| Agent | `tyr-agent`, Keyring, `tyr-agent-server`, `tyr-crypto`, `tyr-blob`, `tyr-otp`, `tyr-uri-match`, `tyr-hardening`, `tyr-ipc`, `tyr-cipherstring`, `tyr-random` | `tyr-agent` |

Shared by both: `tyr-cipherstring`, `tyr-ipc`, `tyr-hardening` and `tyr-random`. They are
context-free; the first two are also key-free, and `tyr-hardening` and `tyr-random` depend on no
`tyr-*` crate.

| Rule | Class | After `v0.4.0` |
| :-- | :-- | :-- |
| CLI side never links `tyr-crypto`, Keyring, `tyr-agent-server` | durable | unchanged |
| CLI side never links `tyr-blob` | durable (#152: blobs are opened in the agent) | unchanged |
| CLI side never links `tyr-uri-match` | durable (#47: no decrypted URI in the CLI) | unchanged |
| CLI side never links `tyr-otp`, and never parses or decrypts a seed | durable (D15, `v0.3.0`) | revisited: the agent computes the code (#92); a typed seed still goes to the agent unparsed |
| Agent side never links `tyr-generator`, `tyr-cipher-json` | durable (`v0.3.0`) | unchanged |
| Agent side never links `tyr-config` | durable (#48: the agent reads no configuration file) | unchanged |
| Agent side never links `tyr-api`, `tyr-store`, `tyr-prompt` | `v0.1.0` only | relaxed: the agent syncs and caches |
| Agent side never links Identity, Vault | `v0.1.0` only | relaxed: those contexts move to the agent |
| Agent side never links `tyr-agent-client` | `v0.1.0` only | stays forbidden if the CLI is the only client |

If the `v0.4.0` shift is dropped, this section and the rule set need a second pass.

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
  `unsafe_code = "deny"` and add `clippy::undocumented_unsafe_blocks = "deny"`. Exactly three call
  sites carry `#[allow(unsafe_code)]` and a `// SAFETY:` comment: `rustix::mm::mlock`,
  `rustix::mm::madvise` (`Advice::LinuxDontDump`) and, on macOS, `libc::ptrace(PT_DENY_ATTACH)`.
  The rule `os-memory-in-hardening-only` denies `rustix::mm::**` and `libc::**` everywhere else
  (`TM-MEM-9`, `TM-MEM-10`). `libc` is a dependency of `tyr-hardening` on macOS only, pinned to the
  version of `Cargo.lock`.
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

```toml
# arch-lint.toml for tyr (arch-lint-cli 0.12.0). Scope names are package names.
preset = "minimal"

[rules.no-unwrap-expect]
enabled = false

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
name = "tyr-store"
paths = ["crates/adapters/store/**"]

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
name = "tyr-agent-server"
paths = ["crates/adapters/agent-server/**"]

[[scopes]]
name = "tyr-cli"
paths = ["crates/bin/tyr/**"]

[[scopes]]
name = "tyr-agent"
paths = ["crates/bin/tyr-agent/**"]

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
from = "tyr-cipher-json"
to = ["tyr-vault-domain", "tyr-vault", "tyr-cipherstring"]
name = "allow-dep:tyr-cipher-json"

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
from = "tyr-store"
to = ["tyr-identity-domain", "tyr-identity", "tyr-vault-domain", "tyr-vault", "tyr-cipherstring"]
name = "allow-dep:tyr-store"

[[allow-dep]]
from = "tyr-config"
to = []
name = "allow-dep:tyr-config"

[[allow-dep]]
from = "tyr-prompt"
to = ["tyr-identity-domain", "tyr-identity", "tyr-vault-domain", "tyr-vault"]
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
to = ["tyr-ipc", "tyr-identity-domain", "tyr-identity", "tyr-vault-domain", "tyr-vault", "tyr-cipherstring"]
name = "allow-dep:tyr-agent-client"

[[allow-dep]]
from = "tyr-agent-server"
to = ["tyr-ipc", "tyr-keyring-domain", "tyr-keyring", "tyr-cipherstring"]
name = "allow-dep:tyr-agent-server"

[[allow-dep]]
from = "tyr-cli"
to = ["tyr-identity-domain", "tyr-identity", "tyr-vault-domain", "tyr-vault", "tyr-api", "tyr-store", "tyr-config", "tyr-prompt", "tyr-ipc", "tyr-agent-client", "tyr-hardening", "tyr-cipherstring", "tyr-generator", "tyr-random", "tyr-cipher-json"]
name = "allow-dep:tyr-cli"

[[allow-dep]]
from = "tyr-agent"
to = ["tyr-keyring-domain", "tyr-keyring", "tyr-agent-server", "tyr-ipc", "tyr-crypto", "tyr-hardening", "tyr-cipherstring", "tyr-random"]
name = "allow-dep:tyr-agent"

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
files = ["crates/kernel/**", "crates/identity/**", "crates/vault/**", "crates/keyring/**", "crates/adapters/ipc/**", "crates/adapters/store/**", "crates/adapters/prompt/**", "crates/adapters/agent-client/**", "crates/adapters/agent-server/**", "crates/adapters/cipher-json/**", "crates/adapters/random/**", "crates/bin/**"]
deny = ["ureq::**", "rustls::**", "webpki_roots::**"]
message = "The HTTP client and TLS stack may be used only in crates/adapters/api (TM-NET-1, TM-CRYPTO-6)."

# The only child process `tyr` starts is the configured pinentry, in one module of `tyr-prompt`
# (TM-LEAK-5, TM-ACTOR-8; pinentry-protocol.md section 4). Every source directory is listed except
# `crates/adapters/prompt/src/pinentry/`: a new crate or file must be added here.
[[restrict-use]]
name = "no-child-process"
files = ["crates/kernel/**/src/**", "crates/identity/**/src/**", "crates/vault/**/src/**", "crates/keyring/**/src/**", "crates/bin/**/src/**", "crates/adapters/ipc/src/**", "crates/adapters/agent-server/src/**", "crates/adapters/agent-client/src/**", "crates/adapters/store/src/**", "crates/adapters/config/src/**", "crates/adapters/api/src/**", "crates/adapters/hardening/src/**", "crates/adapters/cipher-json/src/**", "crates/adapters/random/src/**", "crates/adapters/prompt/src/lib.rs", "crates/adapters/prompt/src/line.rs", "crates/adapters/prompt/src/stdin.rs", "crates/adapters/prompt/src/terminal.rs"]
deny = ["std::process::Command", "std::process::Command::**", "std::process::Child", "std::process::Child::**", "tokio::process::**"]
message = "A child process may be started only by the pinentry module of tyr-prompt (TM-LEAK-5, TM-ACTOR-8)."

# `unsafe` and the raw memory and process calls live in `tyr-hardening` only (TM-MEM-9,
# TM-MEM-10; crate-layout.md section 6).
[[restrict-use]]
name = "os-memory-in-hardening-only"
files = ["crates/kernel/**", "crates/identity/**", "crates/vault/**", "crates/keyring/**", "crates/adapters/ipc/**", "crates/adapters/store/**", "crates/adapters/prompt/**", "crates/adapters/api/**", "crates/adapters/agent-client/**", "crates/adapters/agent-server/**", "crates/adapters/cipher-json/**", "crates/adapters/random/**", "crates/bin/**"]
deny = ["rustix::mm::**", "libc::**"]
message = "Memory locking, madvise and raw libc calls may be used only in crates/adapters/hardening (TM-MEM-9, TM-MEM-10)."
```

## 8. Proof run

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

Non-binding. Crates for the SSH agent, notifications, and the differences of bitwarden.com
(`v0.2.0` and later) are not specified here. They are added by the issues that need them, each
amending this document and the rule set together. The `v0.4.0` shift of section 5 is the only
planned change to the `v0.1.0` rules.

## 12. References

- Issues in `jaoppb/tyr`: epic #1, #2, #3 (no placeholder crate, `arch-lint` packaging), #4, #5,
  #6, #7, #12 (Rust gates), #14, #15, #16, #131 (`v0.3.0` crates and edges).
- [CLI-to-agent IPC contract](ipc-contract.md): the CLI and agent split, the request set, and the
  `v0.4.0` shift.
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
