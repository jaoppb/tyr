# Bitwarden contracts

## 1. Scope, target server, and non-goals

Status: current through `v0.5.0`.

This document states the Bitwarden wire and cryptography contracts that `tyr` relies on. It has
two target servers:

- **Vaultwarden**, the server of `v0.1.0`: sections 3 to 19. Everything there was first verified
  against a local Vaultwarden `1.37.5` (Docker image `vaultwarden/server:1.37.5`, bundled web vault
  `2026.10.1`) on 2026-12-12, and against the reference sources pinned in section 2. Since #149
  (2026-12-21) the pin is `1.38.0` (`vaultwarden/server:1.38.0`, bundled web vault `2026.11.5`):
  section 15.3 says how it was re-verified. An observation keeps the version and date it was made
  on. Other server versions are unverified.
- **bitwarden.com**, in its US and EU regions, the server of `v0.2.0` (#42): section 20, which
  records what the official cloud demands beyond sections 4 to 9. It was read in `BW` and `CL` at
  the pins and observed on both regions on 2026-12-19 (#110). Section 20 states what is observed
  and what is only read.

Section 21 is the write contract of `v0.3.0` (#43, #130): creating, updating, trashing, restoring
and purging a personal login cipher, and creating, renaming and deleting a folder, on Vaultwarden
Vaultwarden. It was observed on `1.37.5` on 2026-12-21, read at the pins, and re-checked on
`1.38.0` by #149 (section 21.17 lists where `1.38.0` answers differently). It is the one place the
write path of `tyr` is specified.

Section 22 records a cipher that Vaultwarden `1.38.0` stores as one encrypted blob (#148): the
shape, when it appears, what a write does to it, and what `tyr` does. It was observed on
2026-12-21 on the `1.38.0` image and read at the sources; `VW` moved to `1.38.0` in #149.

Section 23 records the notification channel of Vaultwarden (#190): how a client learns that the
vault changed without polling. It was observed on the `1.38.0` image and read at the sources on
2026-12-23.

The pins of section 2 were last moved on 2027-01-02 (#314: `CL` to `web-v2026.11.6`; `VW` to
`1.38.0` on 2026-12-21, #149; `SDK` and `BW` on 2026-12-17, #103). The document was re-verified
against them on 2026-12-21 (#129, then #149: sections 15.2 and 15.3 say how, and why `VW` did not
move the first time), on 2026-12-23 (#189, section 15.4: no pin moved), on 2026-12-26 (#251,
section 15.5: no pin moved) and on 2027-01-02 (#314, section 15.6). The observations keep the
dates they were made on.

`v0.1.0` calls: prelogin, the identity token endpoint (password grant with a TOTP second factor,
and refresh), and `/sync` for read and list. It decrypts the user key, the item keys and the
fields of personal-vault login items.

Non-goals:

- SSO, API-key sign-in, second factors other than TOTP, and self-hosted official servers (#64).
  Section 20 documents bitwarden.com; it implements nothing.
- Organizations and collections, cards, identities, secure notes, SSH keys, attachments, sends.
- Any vault-mutating request in sections 3 to 19: `v0.1.0` makes none. Section 21 specifies the
  writes of `v0.3.0`; section 17 lists the requests the test fixture makes, which is a fixture
  note, not a contract.
- Writes on bitwarden.com, organization items, other item types, attachments, sends, and the bulk
  and import endpoints (section 21 leaves them out as well).
- Background sync scheduling and push relays for mobile devices. The notification channel of
  Vaultwarden is section 23; bitwarden.com's is not documented.
- Implementing remember-device (it is documented in section 7.2 only).
- Key lifetime, zeroization, token and device-identifier storage, attacker assumptions (the threat
  model owns these), exit codes, messages and prompting (the CLI surface document owns these).

In `v0.1.0` the component that performs every KDF, computes the master password hash, holds the
user key and decrypts cipherstrings is the agent (see [the IPC contract](ipc-contract.md)). Every
obligation below is stated on "the component performing the operation"; this document does not
restate the IPC split.

The vectors in [`bitwarden-contracts/vectors.json`](bitwarden-contracts/vectors.json) and the
citation manifest in [`bitwarden-contracts/references.json`](bitwarden-contracts/references.json)
belong to this document.

## 2. References, pins and licence outcome

One pin per repository, fixed for the whole document:

| Short name | Repository | Tag | Commit SHA | Licence used |
| :-- | :-- | :-- | :-- | :-- |
| `VW` | `dani-garcia/vaultwarden` | `1.38.0` | `d9c15a57f626348db121e48341e2a4c6b56b5547` | AGPL-3.0 |
| `CL` | `bitwarden/clients` | `web-v2026.11.6` | `ac1849dba356e1e10116b56f9cab726541f30193` | GPL-3.0 parts |
| `SDK` | `bitwarden/sdk-internal` | `rust-v4.0.0` | `b865d1db0025d9d12bea871a3a131c05aaeed205` | GPL-3.0 option |
| `BW` | `bitwarden/server` | `v2026.11.4` | `36b47626c1d3924dc2f5a406aa2883f04359b94d` | AGPL-3.0 |

On 2026-12-21 (#129, again at #149) `CL`, `SDK` and `BW` were still the newest releases of their
repositories. `VW` moved from `1.37.5` to `1.38.0` (2026-12-20) in #149, once `tyr` (#146) and the
test seeder (#147) worked on it (sections 15.2 and 15.3). Every `VW:` citation now refers to the
`1.38.0` commit; a statement that names `1.37.5` was observed there and says so.

On 2026-12-23 (#189) the four tags above were still the newest releases of their repositories
(for `CL`, the newest `web-v` release), so no pin moved (section 15.4). On 2026-12-26 (#251)
they still were (section 15.5). On 2027-01-02 (#314) `CL` moved to `web-v2026.11.6`; the other
three were still the newest releases of their repositories (section 15.6).

The pinned `VW` tag matches the server image used for verification (`just acceptance` and the
`Live Contract` workflow take their image from `references.json`). The pinned `CL` tag is a
newer web release than the web vault bundled in that image (`2026.10.1`); the document
cites `CL` only for client-side behaviour, which is read at the pin.

`BW` is the official server (#42, decision D1), pinned so that the bitwarden.com contracts of
`v0.2.0` can cite its behaviour. Section 20 cites it. The server deployed on bitwarden.com is not
the pinned tag: where an observation and the pin disagree, section 20 records the observation and
says so.

Licence outcome for `bitwarden/server` (the root `LICENSE.txt` was read at the pinned tag on
2026-12-17): the source is under the GNU AGPL v3.0 by default, except the `bitwarden_license/`
directory, which is under the Bitwarden License. Decision: the repository is used as a read-only
reference under the AGPL v3.0, with the same no-copy rule as the others, and nothing under
`bitwarden_license/` is opened or cited (the rule of the next paragraph).

Licence outcome for `bitwarden/sdk-internal` (the root `LICENSE` file was re-read at the pinned
tag on 2026-12-12): the source is offered under the GNU GPL v3.0 or the Bitwarden SDK License
v2.0, at the reader's choice, except any directory whose name is `bitwarden` followed by
`_license`, which is covered by the SDK License only. Decision: the repository is used as a read-
only reference under the GPL v3.0 option, with the same no-copy rule as `bitwarden/clients`.
Nothing under such a directory, in any repository, is opened or cited.

No-copy rule: this document, the vectors and the manifest are written in our own words. No code
excerpt, constants table, fixture or test vector was copied from any reference. The vectors were
generated from throwaway local accounts (section 13).

## 3. Conventions

- A citation is written `REPO:path` (for example `VW:src/api/identity.rs`), optionally followed by
  a function or type name, and always refers to that repository at its pin from section 2.
  Every citation appears in `references.json` with the sections that rely on it.
- Terms follow the glossary in [bounded-contexts.md](bounded-contexts.md#5-ubiquitous-language):
  "sign-in" is the act of authenticating, and "login" names only the item type. Wire names
  (`cipher`, `key`, `EncString`-style strings, endpoint names such as prelogin) appear here because
  this document describes the wire; they belong inside the API adapter in code. No glossary term
  needed to change.
- "Observed" means observed on the local Vaultwarden `1.37.5` on 2026-12-12.
- Field names are quoted exactly. The identity token response uses `PascalCase` keys for the
  account fields (`Key`, `Kdf`, `KdfIterations`, `PrivateKey`, ...) and `snake_case` for the OAuth
  fields (`access_token`, `refresh_token`, `expires_in`, `token_type`, `scope`). `/sync` and
  prelogin responses use `camelCase`. Requests to the token endpoint are form-encoded; prelogin is
  JSON.
- Binary values are standard base64 with padding inside cipherstrings and in the master password
  hash; the vectors state hex or base64 for every binary field.
- "Reject" means fail closed: stop, report an error of the named class, produce no plaintext.

## 4. Client identity and device headers

`v0.1.0` presents itself as the official command-line client class:

| Field (token request form) | Value | Observed requirement |
| :-- | :-- | :-- |
| `client_id` | `cli` | Required; the server accepts any non-empty value on the password grant |
| `deviceType` | `25` on Linux, `24` on macOS | Required; the server accepts any value |
| `deviceName` | `tyr` | Required |
| `deviceIdentifier` | a random UUID generated by `tyr` | Required |
| `scope` | `api offline_access` exactly | Required; any other string is rejected |

The device type numbers are the command-line client types of the official client and the server
(`CL:libs/common/src/enums/device-type.enum.ts`, `VW:src/db/models/device.rs`). Where the
identifier is stored is out of scope here.

**The version header.** The password grant carries one HTTP header, `Bitwarden-Client-Version`,
and `tyr` sends the fixed value `2026.10.1` (its own `tyr-api` constant). It is not `tyr`'s
version: `tyr` is `0.x`, below the floor below, so its own version would be refused. It is a claim
of protocol compatibility, the lowest value that clears the floor, and it moves only in a pull
request that re-verifies the floor (section 15.2).

- Vaultwarden `1.37.5` ignores the header (observed: token, refresh and `/sync` all succeed
  without any `Bitwarden-Client-*` header).
- Vaultwarden `1.38.0` reads it on every login type, right after the credentials are checked: a
  header that is absent or not a dotted number answers `400`, `error: version_header_missing`;
  for an account in the newer key format, a value below `2026.10.1` answers `400`,
  `error: invalid_client_version`. The floor is `2026.10.2` when the `Device-Type` request header
  names a desktop client; `tyr` sends no `Device-Type` header (the server then reads an unknown
  browser), so `2026.10.1` is its floor. A refresh does not run the check (read:
  `VW:src/api/identity.rs`, `check_client_version` and `client_version_error`;
  `VW:src/auth.rs`, `ClientHeaders`). bitwarden.com applies the same rule (section 20.2).
  Observed on the `1.38.0` image (2026-12-21, #146): with only this header on the password grant
  (no name, no `Device-Type`), both fixture accounts sign in, and the live driver and the
  acceptance scenario pass.
- `tyr` sends the header on the password grant, including the repeat with the second-factor
  code, and, from `v0.6.0`, on `GET /api/sync` (section 24.2); on no other request. It sends no
  `Bitwarden-Client-Name` header: neither server reads it for the grant, and `tyr` never presents
  itself as another product's client (the exception above is the version only).

Each of the five form fields above produced a `400` ("cannot be blank") when omitted.

Source of the required-field checks and the scope rule: `VW:src/api/identity.rs` (`login`) and
`VW:src/auth.rs` (`AuthMethod`).

## 5. Prelogin

Request: `POST /identity/accounts/prelogin`, JSON body with one field `email`. A missing `email`
returns `422`.

Response (observed): `kdf` (0 = PBKDF2-SHA256, 1 = Argon2id), `kdfIterations`, `kdfMemory`,
`kdfParallelism` (the last two are `null` for PBKDF2), and a `kdfSettings` object with
`kdfType`, `iterations`, `memory`, `parallelism`. Memory is in MiB. `salt` is `null`. The email is
matched case-insensitively (`PBK@...` returned the same parameters).

An unknown email does not fail: the server answers with default parameters (observed Argon2id,
3 iterations, 64 MiB, 4 lanes), so prelogin cannot be used to tell whether an account exists, and
a client must not infer anything from it. A wrong guess surfaces only at the token step.

The component performing the KDF checks the response before deriving anything (section 12): an
unknown `kdf` type or parameters outside the floor and ceiling are rejected.

Sources: `VW:src/api/core/accounts.rs` (`prelogin`), `VW:src/api/identity.rs` (prelogin routes),
`CL:libs/legacy-crypto/src/models/kdf-config.ts`.

## 6. Identity token: password grant

Request: `POST /identity/connect/token`, form-encoded:

- `grant_type=password`
- `username`: the account email
- `password`: the master password hash from section 10.3 (base64), never the master password
- the five fields of section 4 (`client_id`, `scope`, `deviceType`, `deviceName`,
  `deviceIdentifier`)

Success (`200`) body keys: `access_token`, `refresh_token`, `expires_in` (7200 seconds observed),
`token_type` (`Bearer`), `scope`, `Key` (the protected user key, a type 2 cipherstring), `Kdf`,
`KdfIterations`, `KdfMemory`, `KdfParallelism`, `PrivateKey`, `AccountKeys`,
`UserDecryptionOptions`, `MasterPasswordPolicy`, `ForcePasswordReset`. `v0.1.0` uses the tokens and
`Key`; it ignores the rest. The access token is a bearer JWT whose claims the client must not
depend on. The refresh token is also opaque to the client.

Error responses (all `400` with a JSON body):

- Wrong password or unknown email: the same message for both ("Username or password is
  incorrect"); the body carries `message` and an `errorModel.message`, plus empty `error` and
  `error_description`.
- Second factor required: see section 7.
- Unsupported `scope`: `message` of the form "Scope (...) not supported".
- Missing required field: `message` naming the field.
- More than the server's sign-in rate limit: `429` ("Too many login requests"). The server's
  default limit is strict enough to trip a scripted client after about ten attempts a minute.

Sources: `VW:src/api/identity.rs` (`login`, password login path), `VW:src/auth.rs`
(`AuthMethod`).

## 7. Second factor

### 7.1 TOTP (the only provider `v0.1.0` sends)

When the account has a second factor, the first token request fails with `400`,
`error: invalid_grant`, `error_description: Two factor required.`, and a list of the available
providers in two places: `TwoFactorProviders` (an array of provider numbers as strings, for
example `["0"]`) and `TwoFactorProviders2` (an object keyed by the same numbers; the value is
`null` for TOTP, and carries provider data for others).

The client repeats the same request, adding:

- `twoFactorProvider=0` (authenticator, required),
- `twoFactorToken=<six-digit code>` (required),
- `twoFactorRemember` (optional; `v0.1.0` omits it or sends `0`).

The device identifier must be the same one used in the first attempt.

A wrong code returns `400` with a `message` containing "Invalid TOTP code" plus the server time.
The server rejects reuse of a code already accepted in the current window, so the client asks for
a fresh code if it needs to repeat a full sign-in. Provider numbers (provider = second-factor
kind): authenticator 0, email 1, Duo 2, YubiKey 3, remember 5, organization Duo 6, WebAuthn 7,
recovery code 8.

`v0.1.0` sends only provider 0. If the server's list does not contain `"0"`, the client stops
with the "unsupported second factor" error class (the CLI document decides the wording). Observed:
requesting provider 1 or 7 for an account that only has TOTP simply returns the "Two factor
required" response again.

Sources: `VW:src/api/identity.rs` (second-factor handling),
`VW:src/api/core/two_factor/authenticator.rs`.

### 7.2 Remember-device (documented, not used in `v0.1.0`)

`v0.1.0` never requests or stores this token and asks for the TOTP code on every full sign-in.
Section 20.5 records the same token on bitwarden.com, with its expiry. For later milestones,
observed once by hand on the local server:

- Sending `twoFactorRemember=1` together with a valid TOTP code makes the success body include an
  extra `TwoFactorToken` (a long opaque string).
- A later sign-in presents it as `twoFactorProvider=5` and `twoFactorToken=<that token>`, with the
  same `deviceIdentifier`. The success body then carries no new such token.
- Presenting the token with a different `deviceIdentifier` returns the normal "Two factor
  required" response, so the token is bound to the device identifier.
- The provider list omits `5` for an account that never asked to be remembered.

Sources: `VW:src/api/identity.rs` (second-factor handling), `VW:src/db/models/two_factor.rs`
(`TwoFactorType`), `VW:src/api/core/two_factor/authenticator.rs`,
`CL:libs/common/src/auth/enums/two-factor-provider-type.ts`.

## 8. Token refresh

Request: `POST /identity/connect/token`, form-encoded: `grant_type=refresh_token` and
`refresh_token`. `client_id` is sent as `cli` for consistency; the server does not require it
(observed). No device fields, no `scope` and no password material are needed.

Success body keys: `access_token`, `refresh_token`, `expires_in`, `token_type`, `scope`. There is
no `Key` or `Kdf` in a refresh response, so refresh never re-delivers the protected user key.
Every refresh issues a new refresh token. Observed: older refresh tokens kept working after a
newer one was issued, but the client replaces the stored value and does not depend on that.

A rejected, empty or expired refresh token returns `400` with `error: invalid_grant` and nothing
else. `v0.1.0` reacts by treating the session as ended and requiring a full sign-in. A `401` on any
authenticated request means the access token expired: refresh once, retry once, then give up.

Sources: `VW:src/api/identity.rs` (`login`, refresh path), `VW:src/auth.rs` (refresh claims).

### 8.1 Client handling of the server's answers

How `tyr` reads sections 4 to 8 (decided in #34). It classifies an answer by status and structure,
never by message text: the server's text is not shown (`cli-surface.md` section 8) and may carry
request content.

| Request | Answer | Result |
| :-- | :-- | :-- |
| prelogin | `200` with `kdf` 0 and a `u32` `kdfIterations` | PBKDF2 |
| prelogin | `200` with `kdf` 1 and `u32` `kdfIterations`, `kdfMemory`, `kdfParallelism` | Argon2id |
| prelogin | `200` with another integer `kdf` | unknown KDF: passed to the agent as such, which answers `unsupported` |
| password grant | `200` with string `access_token`, `refresh_token` and a `Key` that parses as a type 2 cipherstring | signed in |
| password grant | `400` whose body has a `TwoFactorProviders` array | second factor required; it holds `"0"` (or the number 0): TOTP; otherwise `unsupported_two_factor` |
| password grant, with or without a code | any other `400` whose `error` is the string `version_header_missing` or `invalid_client_version` | `client_version_refused`: the server requires a newer client (section 4; `VW:src/api/identity.rs`, `client_version_error`) |
| password grant without a code | any other `400` | `wrong_password` |
| password grant with a code | any other `400`, or "second factor required" again | `wrong_totp_code` |
| refresh | `200` with string `access_token` and `refresh_token` | refreshed |
| refresh | any `400` | session expired |
| any | `429` | rate limited |
| any | connection, DNS or timeout failure | unreachable |
| any | TLS or certificate failure | certificate not accepted |
| any | anything else: 3xx, `401`, `404`, `5xx`, not JSON, a missing or mistyped field, over 1 MiB | not understood |

Rules:

- **No redirect is followed** (`TM-NET-5`): any 3xx answer is "not understood", and the target
  receives no request.
- **Headers**: `User-Agent: tyr/<version>` and `Accept: application/json`; the password grant
  alone adds `Bitwarden-Client-Version` (section 4); no `Bitwarden-Client-Name` header anywhere.
  The token request is `application/x-www-form-urlencoded`, the prelogin request
  `application/json`.
- **`twoFactorRemember` is never sent** (section 7.2). The second-factor request repeats the first
  with `twoFactorProvider=0` and `twoFactorToken`, and the same device identifier.
- **The `Kdf*` fields of the token answer are ignored**: the prelogin values are used, so one
  account has one set of parameters per login.
- **Secrets in bodies** (`TM-MEM-12`): a secret field that is not a plain JSON string (for
  example one with an escape sequence) is "not understood", so the secret is borrowed from the
  buffer and copied once into a zeroizing type. An answer is read up to 1 MiB.
- **Proxy variables are ignored**, and the trust roots are the bundled ones plus the account's CA
  file (`TM-NET-4`, `TM-NET-6`). The client library takes one root set per agent, so `tyr` makes
  two attempts. With a CA file (#230): first with that file's certificates only and, only when the
  certificate is not accepted, the same request again with the bundled roots. Without one: the
  bundled roots. A handshake that fails verification sends no request, so the two attempts
  together accept exactly what the union of both root sets accepts.
- **Refused handshakes**: the CA file goes first so that a server with a private CA sees no
  handshake that `tyr` refuses. The price: an account with a CA file whose server has a publicly
  trusted certificate has one refused handshake per connection. Nothing is remembered between
  connections.
- **An unusable CA file** (unreadable, no certificate, or, for the notification channel, a
  certificate that cannot be a root) is never skipped: a request is "certificate not accepted" and
  the channel is "not available", and neither tries the bundled roots.

## 9. `/sync`

Request: `GET /api/sync` with `Authorization: Bearer <access_token>`. The query flag
`excludeDomains=true` is accepted; it empties the `domains` field of the response. Without a valid
token the server returns `401`.

Top-level keys (observed, `camelCase`): `object`, `profile`, `folders`, `ciphers`, `collections`,
`policies`, `policiesNew`, `sends`, `domains`, `userDecryption`. `v0.1.0` reads only `profile`,
`folders` and `ciphers`. `userDecryption.masterPasswordUnlock` carries `kdf`,
`masterKeyEncryptedUserKey`, `salt` and, on `1.38.0` (read) and on bitwarden.com (section 20.9,
observed), `containedKeyId`; the key is additive and `tyr` ignores it.

Needed from `profile`: `key` (the protected user key, identical to the token response `Key`) and,
from `v0.3.0`, `id` (the user's UUID, kept as `user_id` in the cache, `local-state.md` section 3,
and sent by a create as `encryptedFor`, section 17.5); `null` in the cache when it is missing or
not a UUID. `email` is not read. Needed from each folder: `id`, `name` (encrypted),
`revisionDate`.

Needed from each cipher:

- `id`, `type` (1 = login), `organizationId`, `folderId`, `deletedDate`, `revisionDate`
- `key`: the optional wrapped item key (section 10.5), a type 2 cipherstring or `null`
- `name`, `notes` (encrypted, may be `null`)
- `login` with `username`, `password`, `totp` (all encrypted, may be `null`) and `uris`, an
  array of objects with `uri` (encrypted) and `match` (a number or `null`, section 19)

`favorite` and `reprompt` are read by nobody: the cache does not keep them (`local-state.md`
section 3), so `tyr item get` shows a reprompt-protected item like any other. `uris[].match` is
read since #47 and kept in the cache: it is the per-URI match rule of section 19. The server
sends it as a number or `null`; it turns a string into a number, or `null` when the string is not
one (`VW:src/db/models/cipher.rs`).

What is skipped, without error: any cipher whose `type` is not 1, any cipher whose
`organizationId` is not `null`, any cipher whose `deletedDate` is not `null`, and every other
field. Skipped items are not decrypted. Folders are shown even when empty. Cipher objects also
carry empty placeholder objects for the other cipher types and an `uriChecksum` per URI. Neither
is used by a read; the checksum is what the writes send and complete (section 21.18).

The observed web vault attaches an item key to every new login item it creates, including items
created through its import tool. So in practice every cipher `v0.1.0` meets carries `key`.

Sources: `VW:src/api/core/ciphers.rs` (`sync`), `VW:src/db/models/cipher.rs` (cipher JSON),
`VW:src/db/models/folder.rs` (folder JSON).

### 9.1 Client handling of `/sync`

How `tyr` reads section 9 (decided in #35). As in section 8.1, an answer is classified by status
and structure, never by message text.

- **Request**: `GET /api/sync?excludeDomains=true`, `Authorization: Bearer <access token>` (the
  header value is built in a zeroizing buffer), the headers of section 8.1, no body and no
  `Bitwarden-Client-*` header; from `v0.6.0` `Bitwarden-Client-Version` (section 24.2). The client
  configuration is the one of section 8.1: no redirect, no proxy, 30-second timeout, the account's
  CA file and then the bundled roots.
- **Limit**: the answer is read up to 64 MiB; every other answer keeps its 1 MiB limit.

| Answer | Result |
| :-- | :-- |
| `200`, a JSON object with arrays `folders` and `ciphers` | fetched |
| `401` | unauthorized: refresh once, retry once, then `sync_failed` (section 8) |
| `429` | rate limited |
| connection, DNS or timeout failure | unreachable |
| TLS or certificate failure, unusable CA file | certificate not accepted |
| anything else: 3xx, `400`, `403`, `404`, `5xx`, not JSON, a missing array, a known field of the wrong JSON type, over 64 MiB | not understood |

- **Skip rules** (silent, not counted): a cipher whose `type` is not 1 (from `v0.6.0` not 1 and
  not 5, section 24), whose `organizationId` is
  not `null`, or whose `deletedDate` is not `null`. A skipped cipher's other fields are not
  examined.
- **Drop rule** (counted): a kept cipher, or a folder, with a field `tyr` cannot hold is left out
  and the others are kept. Such a field is an `id` or `folderId` that is not a UUID, a `null` or
  missing `name`, an unusable `revisionDate`, or any cipherstring that does not parse as type 2
  (`key`, `name`, `notes`, `login.username`, `login.password`, `login.totp`, a `uris[].uri`),
  or a `uris[].match` that is a number but not an integer from 0 to 255 (a `uris[].match` of any
  other JSON type, a string included, is "not understood" like any known field of the wrong type).
  `tyr vault sync` reports the count and nothing that identifies the entry.
- **Tolerated**: `login: null` or `uris: null` on a login item (kept, with no login fields or no
  URIs); a URI entry whose `uri` is `null` (that entry only is left out, not counted); a missing
  optional key reads as `null`; unknown fields are ignored.
- **`profile.key`**: read when it parses as a type 2 cipherstring, else treated as absent. The
  sync is accepted only when it equals the session's protected user key, compared as wire text:
  a different, missing or unparsable value means the session no longer matches the account
  (`session_expired`), and nothing is written. `tyr` does not adopt a changed key.
- **Wire names** (`cipher`, `organizationId`, ...) stay inside `tyr-api`; nothing of a body or a
  header is logged.

## 10. Key hierarchy

```text
master password + email + KDF parameters
  -> master key (32 bytes)
       -> master password hash   (sent to the server as the password)
       -> stretched master key   (64 bytes: encryption key + MAC key)
            -> unwraps the protected user key (64 bytes: encryption key + MAC key)
                 -> unwraps each item key (64 bytes) and decrypts folder names
                      -> decrypts the fields of one cipher
```

### 10.1 Master key

The master key is 32 bytes, derived from the master password (UTF-8) and the email:

- PBKDF2-HMAC-SHA256: salt is the email, trimmed and lowercased, as UTF-8; iterations from
  prelogin; 32-byte output.
- Argon2id: salt is the SHA-256 digest of that same trimmed, lowercased email; iterations, memory
  (prelogin value in MiB, so memory in KiB is the value times 1024) and parallelism from prelogin;
  Argon2 version `0x13`; 32-byte output.

Sources: `SDK:crates/bitwarden-crypto/src/keys/kdf.rs`,
`SDK:crates/bitwarden-crypto/src/keys/master_key.rs`.

### 10.2 Unknown KDF types

Only the two kinds above exist for `v0.1.0`. Any other `kdf` value from prelogin is rejected
before deriving (section 12).

### 10.3 Master password hash

The hash sent as `password` is one more round of PBKDF2-HMAC-SHA256 with the master key as the
password, the master password (UTF-8) as the salt, one iteration and a 32-byte output, encoded in
base64. The single iteration is the "server authorization" purpose; the same construction with
two iterations is a local-only purpose that is never sent.

Source: `SDK:crates/bitwarden-crypto/src/keys/master_key.rs` (`HashPurpose`,
`derive_master_key_hash`).

### 10.4 Stretched master key and user key

The stretched master key is two independent 32-byte values produced by HKDF-Expand (SHA-256) from
the master key as the pseudo-random key: one with the info string `enc`, one with `mac`. They form
a type 2 key pair.

The protected user key (`Key` in the token response, `profile.key` in `/sync`) is a type 2
cipherstring. Decrypting it with the stretched master key yields 64 bytes: the first 32 are the
user encryption key, the last 32 the user MAC key. Any other length, or any other cipherstring
type for the user key, is rejected (section 12).

Source: `SDK:crates/bitwarden-crypto/src/keys/utils.rs` (`stretch_key`),
`SDK:crates/bitwarden-crypto/src/keys/user_key.rs`.

### 10.5 Item key

When a cipher's `key` is not `null`, it is a type 2 cipherstring that, decrypted under the user
key, yields 64 bytes (encryption key then MAC key). Every encrypted field of that cipher
(`name`, `notes`, `login.username`, `login.password`, `login.totp`, each `uris[].uri`) is then
decrypted under the item key, not the user key. Observed: decrypting those fields with the user
key fails the MAC check. When `key` is `null`, the fields are decrypted directly under the user
key. Folder names are always under the user key.

This is why the optional wrapped item key in the IPC decrypt request is required, not
speculative: a cipher with an item key is undecryptable without it.

Sources: `CL:libs/common/src/vault/services/cipher.service.ts`,
`CL:libs/common/src/vault/models/domain/cipher.ts`.

## 11. Cipherstring format

A cipherstring is `<type>.<parts>`. `v0.1.0` accepts type 2 only (AES-256 in CBC mode with
HMAC-SHA256, encrypt-then-MAC): the text after the dot is three base64 parts separated by `|`:

1. the IV (16 bytes),
2. the ciphertext (a non-zero multiple of 16 bytes, PKCS#7 padded),
3. the MAC (32 bytes), HMAC-SHA256, keyed by the MAC key, over the IV followed by the ciphertext.

The plaintext is UTF-8 text for fields and raw bytes for keys.

Rejected types, each with a class (section 12): type 0 (AES-CBC with no MAC), types 3 to 6 (RSA
forms) and type 7 (the COSE encoding, carrying XChaCha20 keys) are "unsupported"; any other
number is "unknown", type 1 included (an id the current client enum no longer defines, which the
vectors classify as `unknown_type`). A string with no
numeric type, a missing part, bad base64 or wrong part lengths is "malformed".

Observed on Vaultwarden `1.37.5` with its bundled web vault: for a freshly registered account the
protected user key, every folder name, every item key and every field of every login item are
type 2. The account also carries an RSA private key and signature-key material in `profile`; these
are not needed for `v0.1.0` and are never decrypted.

Sources: `CL:libs/legacy-crypto/src/enums/encryption-type.enum.ts`,
`CL:libs/legacy-crypto/src/models/enc-string.ts`,
`SDK:crates/bitwarden-crypto/src/enc_string/symmetric.rs`.

## 12. Protocol rules

These are obligations on the component performing the operation (the agent in `v0.1.0`).

1. **MAC before decrypt.** Verify the MAC, with a constant-time comparison, before running any
   decryption. Never return plaintext from a string whose MAC failed. Class: `mac_mismatch`.

2. **Reject unauthenticated types.** Type 0 and every non-type-2 string are rejected, never
   downgraded to a weaker mode. Class: `unsupported_type`.

3. **Fail closed on unknown types.** An unknown cipherstring type number is `unknown_type`; an
   unknown KDF type is an error before any derivation. Do not guess, do not fall back.

4. **Malformed input** is `malformed`; it never partially decrypts.

5. **Key lengths.** The unwrapped user key and every item key must be exactly 64 bytes;
   otherwise reject.

6. **KDF floor.** Reject prelogin parameters below the minimums the official client enforces on
   prelogin responses (these defend against a server that downgrades the work factor):
   PBKDF2 at least 5000 iterations; Argon2id at least 2 iterations, at least 16 MiB of memory and
   at least 1 lane. Source: `CL:libs/legacy-crypto/src/models/kdf-config.ts`.

7. **KDF ceiling (proposed by `tyr`; upstream has no prelogin ceiling).** Reject parameters above:

   | Parameter | Maximum | Rationale |
   | :-- | :-- | :-- |
   | PBKDF2 iterations | 10,000,000 | Five times the official setting maximum; bounds a hostile server to seconds of work |
   | Argon2id iterations | 20 | Twice the official setting maximum |
   | Argon2id memory | 2048 MiB | Twice the official setting maximum; keeps allocation bounded |
   | Argon2id parallelism | 32 | Twice the official setting maximum |

   The official setting maxima (PBKDF2 2,000,000; Argon2id 10 iterations, 1024 MiB, 16 lanes) are
   read from the same file as the floor. Accounts above these ceilings are refused, not clamped.

Rejection classes are shared with the vectors: `mac_mismatch`, `unsupported_type`, `unknown_type`,
`malformed`.

## 13. Known-answer vectors

[`bitwarden-contracts/vectors.json`](bitwarden-contracts/vectors.json) holds the vectors.

How they were produced:

1. `vaultwarden/server:1.37.5` ran locally on `localhost` with self-signed TLS (the web vault
   refuses plain HTTP) and a throwaway data directory.
2. The bundled web vault, driven by a headless Chromium, registered two accounts (one PBKDF2 at
   650,000 iterations, one Argon2id at 4 iterations, 32 MiB, 2 lanes), set those non-default KDF
   parameters, created a folder and login items (name, username, password, one URI, notes, a TOTP
   secret) in each, and enabled authenticator 2FA on the PBKDF2 account. One item per Argon2id
   account came from the web vault's import tool.
3. An independent Python script, written without reading reference code, performed prelogin, the
   token request with a TOTP code, refresh and `/sync` over HTTP, derived the keys and decrypted.
   It reproduced every plaintext entered in step 2 for both accounts. That agreement is the proof
   of correctness.
4. The script wrote the vectors. The scripts, tokens, raw `/sync` payloads and container data are
   not committed and were destroyed with the container.

Every secret in the vectors file belongs to a destroyed throwaway account.

The vectors belong to the `VW` pin: they are regenerated when it moves (section 15). The pin bumps
of 2026-12-17 and of #129 left `VW` at `1.37.5`, so until #149 the file was the one generated on
2026-12-12. It was regenerated on `1.38.0` on 2026-12-21 (#149), as follows, and the steps above
describe the first generation only.

Regeneration on `1.38.0` (#149):

1. `vaultwarden/server:1.38.0` (bundled web vault `2026.11.5`) ran in a throwaway container with a
   memory file system for `/data`, signups open and no mail, on `127.0.0.1`.
2. A new Python script, not committed and destroyed on the day, registered the same two accounts
   (the same emails and master passwords, the PBKDF2 one at 650,000 iterations, the Argon2id one at
   4 iterations, 32 MiB, 2 lanes) over HTTP, with a fresh random user key each and the key pair
   that `1.38.0` requires (sections 17.1 and 22.8). It enabled the authenticator second factor,
   created a folder and one login item with an item key per account, signed in with a TOTP code
   and read `/sync`. It was written from sections 5 to 13 and 17 of this document alone, without
   reading `tyr-crypto`, the other crates or any reference code. Its HTTP, key-derivation and
   cipherstring steps follow the test seeder `tests/live/seed.py`, which is itself written
   independently of the Rust crypto.
3. It decrypted everything it had sent from the `/sync` answer (the protected user key under the
   stretched master key, the folder name, the item key and the six item fields) and compared each
   with the plaintext entered. That agreement is the proof of correctness, as in the first
   generation.
4. It wrote the same 88 cases, with the same names, the same order and the same plaintexts, and
   the fixed IVs and plaintexts of the encryption cases of #130 (re-encrypted under the new keys,
   each decrypted again and its MAC checked). The negative cases are built from the new strings by
   the same mutations (the first byte of the part, XORed with 1, for the flipped bytes).

What changed in kind: the web vault was not used, so the item keys and the item ciphers are now
made by the script and not by an official client; the 2026-12-12 vectors, made through the web
vault, were the only official-client ones. The decrypt direction is unchanged, and the "item key
cipherstring is accepted" evidence is now the script's own, checked by the server (it stored and
returned them) and by the independent decryption above.

Constants outside `vectors.json` that were made under the old keys (the TOTP secrets of #92, the
padding case of the keyring tests, and the copy of it in `tyr-crypto`'s `rules.rs`) were re-made
under the new keys with the same IVs and plaintexts, and each was decrypted again (#149). That is
the only change under `crates/` of #149 (two test files). The wrong-length protected key under the
stretched master key did not change, because that key depends on the password, the email and the
KDF only.

Cases (per KDF unless noted): master key; master password hash; stretched master key; user-key
unwrap; field decryption under the user key (a folder name); item-key unwrap; field decryption
under the item key (name, username, password, TOTP secret, URI, notes); a field of an item-key
cipher refused under the user key; and negative cases built from those strings: a flipped MAC
byte, ciphertext byte or IV byte, the unauthenticated type prefix, a removed type, an RSA type,
an unknown type, and three malformed forms, each with its expected rejection class.

Encryption known answers (#130). The file also holds the cases whose name has `_encrypt_` in it:
per KDF account, a field under the user key and a field under the item key, each for a plaintext
of 0, 15, 16 and 17 bytes and one with multi-byte UTF-8, and a fixed 64-byte item key wrapped
under the user key. Each has a fixed key (the user key or the item key of the same account, as
the cases above publish them), a fixed IV of sequential bytes, the plaintext and the exact
cipherstring. They were made on 2026-12-21 by a second independent script, written for #130 from
section 11 alone, without reading `tyr-crypto` or any reference code. It encrypted with a general
AES library and, before writing any case, checked its output two ways: by decrypting it with the
method of the existing decryption cases (MAC first, then CBC, then PKCS#7), and by decrypting and
authenticating it with the `openssl` command-line tool. It decrypted four existing cases of the
file as well. Like the first script it is not committed, and it was destroyed on the day. No new
account and no KDF run was involved, so nothing here depends on the Vaultwarden image. The tests
run the new cases in the decrypt direction; #133 adds the encrypt direction.

Blob vectors (#152). The `blob_cases` list of the file holds the known answers of section 22.6:
a login and a minimal item sealed under a `vectors.json` account's item key, a login under its
user key, one under the Argon2id account's item key, and negative cases, each with its rejection
class (`blob_rejection_classes`). They were made on 2026-12-22 by a Python script written from
section 22.6 alone, with general AES and CBOR libraries and without reading `tyr-crypto`,
`tyr-blob` or reference code. Before writing a case it opened the constants the `SDK` tests record
at the pin (section 22.6), read from a scratch copy of the source and never copied here. The
content-encryption keys, key ids and nonces are synthetic (hashes of the case name), the wrapping
keys are those of the destroyed throwaway accounts. The authenticated negatives are sealed again
with the one thing wrong, so each is refused for that reason. The script, the scratch copy and the
probe output were destroyed. No server was involved.

Gap, stated plainly: the web vault always attaches an item key, so no official-client cipher
without an item key exists, and no password-under-the-user-key vector exists. The user-key field
case therefore uses a folder name. The "no item key" path in section 10.5 follows the reference
reading but has no official-client vector.

## 14. Write-path constraints

Superseded by [section 21](#21-write-contracts-ciphers-and-folders-vaultwarden), which turns each
of these constraints into a contract, observed on Vaultwarden `1.37.5`:

- Round-trip unmodelled fields: the update body is built from the cipher object by the table of
  section 21.4.
- Honour the revision date: `lastKnownRevisionDate`, and the rule of section 21.6.
- Preserve item keys: section 21.5 (what an absent `key` does) and rule 5 of section 21.14.
- Never downgrade the encryption type of any string: section 21.14, rule 1.
- Never write a cipher type or field that `v0.1.0` skips on read: section 21.2 (type 1 only).

## 15. Drift-sensitive values and the pin-bump rule

Every value below was taken from a reference at its pin, or observed on `1.37.5` or `1.38.0`. The
`Verified` column is the date of the last check against the pins of section 2 (sections 15.1 to
15.6).
The rows of section 20 were read at the pins and observed on bitwarden.com on the date shown;
"(read)" marks a row that was not observed. The live contract test does not exercise them.

| Value | Where it matters | Citation | Verified |
| :-- | :-- | :-- | :-- |
| PBKDF2 prelogin minimum 5000 | section 12 | `CL:libs/legacy-crypto/src/models/kdf-config.ts` | 2027-01-02 |
| Argon2id prelogin minimums 2 / 16 MiB / 1 | section 12 | `CL:libs/legacy-crypto/src/models/kdf-config.ts` | 2027-01-02 |
| Official setting maxima (basis of the ceilings) | section 12 | `CL:libs/legacy-crypto/src/models/kdf-config.ts` | 2027-01-02 |
| Command-line device types 24 and 25 | section 4 | `CL:libs/common/src/enums/device-type.enum.ts` | 2027-01-02 |
| Accepted `client_id`, required form fields, scope string | section 4 | `VW:src/api/identity.rs` | 2027-01-02 |
| Cipherstring type numbers (0, 2, 3 to 7) | section 11 | `CL:libs/legacy-crypto/src/enums/encryption-type.enum.ts` | 2027-01-02 |
| Second-factor provider numbers | section 7 | `VW:src/db/models/two_factor.rs` | 2027-01-02 |
| `/sync` field names and casing | section 9 | `VW:src/api/core/ciphers.rs` | 2027-01-02 |
| Argon2 salt hashing, HKDF info strings, hash iterations | section 10 | `SDK:crates/bitwarden-crypto/src/keys/kdf.rs` | 2027-01-02 |
| Item-key handling | section 10.5 | `CL:libs/common/src/vault/services/cipher.service.ts` | 2027-01-02 |
| Registration fields, the KDF bounds the server enforces | section 17.1, 17.2 | `VW:src/api/core/accounts.rs` | 2027-01-02 |
| Authenticator enable flow (verification token bound to the seed) | section 17.3 | `VW:src/api/core/two_factor/authenticator.rs` | 2027-01-02 |
| Cipher-create fields (`encryptedFor`, `key`, `login`) | section 17.5 | `VW:src/api/core/ciphers.rs` | 2027-01-02 |
| TOTP secret forms, Steam alphabet and order, defaults | section 18 | `SDK:crates/bitwarden-vault/src/totp.rs`, `CL:libs/common/src/vault/services/totp.service.ts` | 2027-01-02 |
| URI match rule numbers, the default rule, per-rule comparison, the `google.com` exception | section 19 | `CL:libs/common/src/models/domain/domain-service.ts`, `CL:libs/common/src/vault/models/view/login-uri.view.ts`, `CL:libs/common/src/platform/misc/utils.ts` | 2027-01-02 |
| `uris[].match` is a number or `null` on the wire | sections 9, 19.1 | `VW:src/db/models/cipher.rs` | 2027-01-02 |
| bitwarden.com hosts per region | section 20.1 | `CL:libs/common/src/platform/services/default-environment.service.ts` | 2026-12-19 |
| `Bitwarden-Client-Version` required on the password grant; the floor `2026.10.1` (desktop `2026.10.2`) for the newer key format | section 20.2 | `BW:src/Identity/IdentityServer/RequestValidators/ClientVersionValidator.cs`, `BW:src/Core/KeyManagement/Constants.cs` | 2026-12-19 |
| Order of the sign-in checks (password, version, second factor, device) | sections 20.2, 20.6 | `BW:src/Identity/IdentityServer/RequestValidators/BaseRequestValidator.cs` | 2026-12-19 |
| US rule on the client name (password grant `429`, prelogin answer) | section 20.2 | observed only; not in `BW` | 2026-12-19 |
| Prelogin `kdfSettings` and `salt`; new-account default Argon2id 6 / 32 MiB / 4 | section 20.3 | `BW:src/Identity/Models/Response/Accounts/PasswordPreloginResponseModel.cs` | 2026-12-19 |
| `error` values `version_header_missing`, `invalid_client_version`, `device_error`; `error_description` of a wrong password | sections 20.4, 20.10 | `BW:src/Identity/IdentityServer/RequestValidators/ClientVersionValidator.cs`, `BW:src/Identity/IdentityServer/RequestValidators/DeviceValidator.cs` | 2026-12-19 |
| Remember token: prefix, device binding, no renewal, 30 days (read) | section 20.5 | `BW:src/Core/Auth/Models/Business/Tokenables/TwoFactorRememberTokenable.cs`, `BW:src/Core/Settings/GlobalSettings.cs` | 2026-12-19 |
| New-device verification: conditions, `newDeviceOtp`, 15 minutes, resend (all read) | section 20.6 | `BW:src/Identity/IdentityServer/RequestValidators/DeviceValidator.cs`, `BW:src/Core/Auth/Services/Implementations/NewDeviceVerificationOtpStore.cs`, `BW:src/Api/Auth/Controllers/AccountsController.cs` | 2026-12-19 (read) |
| No captcha | section 20.8 | absence in `BW` and `CL` | 2026-12-19 |
| Refresh token not replaced on use; `expires_in` 3600; item types filtered by client version | section 20.9 | `BW:src/Identity/IdentityServer/StaticClientStore.cs`, `BW:src/Api/Vault/Controllers/SyncController.cs` | 2026-12-19 |
| Type 7 private key and signature keys of a new account | section 20.11 | `BW:src/Core/Entities/User.cs` | 2026-12-19 |
| Blob layers: the CEK as a padded `COSE_Key` in a type 2 `wrapped_cek`, the COSE_Encrypt0 headers, padding, and the version 1 content | section 22.6 | `SDK:crates/bitwarden-vault/src/cipher/blob/v1.rs`, `SDK:crates/bitwarden-crypto/src/safe/data_envelope.rs`, `SDK:crates/bitwarden-crypto/src/cose/mod.rs` | 2027-01-02 |
| Write routes the `CL` pin sends: `POST /ciphers`, `PUT /ciphers/<id>`, `PUT /ciphers/<id>/delete`, `PUT /ciphers/<id>/restore`, `DELETE /ciphers/<id>`, `POST`, `PUT` and `DELETE` on `/folders` | section 21.1 | `CL:libs/common/src/vault/services/cipher-sdk.service.ts`, `SDK:crates/bitwarden-vault/src/cipher/cipher_client/create.rs`, `SDK:crates/bitwarden-vault/src/cipher/cipher_client/edit.rs`, `SDK:crates/bitwarden-vault/src/cipher/cipher_client/delete.rs`, `SDK:crates/bitwarden-vault/src/cipher/cipher_client/restore.rs`, `CL:libs/common/src/vault/services/folder/folder-api.service.ts`, `CL:libs/common/src/vault/models/request/folder.request.ts`, `VW:src/api/core/ciphers.rs`, `VW:src/api/core/folders.rs` | 2027-01-02 |
| The cipher body: required keys, ignored keys, the answer statuses | section 21.2 | `VW:src/api/core/ciphers.rs` | 2027-01-02 |
| The update replaces the whole cipher: what an absent field does, and the keys a `/sync` object maps to | sections 21.4, 21.5 | `VW:src/api/core/ciphers.rs`, `VW:src/db/models/cipher.rs` | 2027-01-02 |
| `lastKnownRevisionDate`: refused when the stored date is 2 s or more later; unparseable dates skip the check; only an update checks | section 21.6 | `VW:src/api/core/ciphers.rs`, `CL:libs/common/src/vault/services/cipher-sdk.service.ts`, `SDK:crates/bitwarden-vault/src/cipher/cipher.rs` | 2027-01-02 |
| A write answer is the same object as `/sync` (cipher and folder); trash, purge and folder delete answer empty | section 21.7 | `VW:src/db/models/cipher.rs`, `VW:src/db/models/folder.rs` | 2027-01-02 |
| The error body and its statuses (`400` JSON for refusals, `422` and `401` HTML); no write route is rate limited (read) | section 21.8 | `VW:src/error.rs`, `VW:src/ratelimit.rs` | 2027-01-02 |
| `encryptedFor` required on update, compared on create only (`1.37.5`); optional and compared on both on `1.38.0` (21.17); the id is `profile.id` | section 21.10 | `VW:src/api/core/ciphers.rs`, `VW:src/auth.rs` | 2027-01-02 |
| Password history: new entry on a password change, newest first, cap 5, entry under the item's key (read), no server cap and date rewriting (observed) | section 21.11 | `SDK:crates/bitwarden-vault/src/cipher/cipher.rs`, `SDK:crates/bitwarden-vault/src/cipher/login.rs`, `SDK:crates/bitwarden-vault/src/password_history.rs`, `VW:src/util.rs` | 2027-01-02 (read for the client rule) |
| Folder delete unlinks its items, no name uniqueness, no revision check | section 21.12 | `VW:src/api/core/folders.rs`, `VW:src/db/models/folder.rs` | 2027-01-02 |
| Trash, restore and purge: shape in `/sync`, already-in-state answers; retention `TRASH_AUTO_DELETE_DAYS` (read) | section 21.13 | `VW:src/api/core/ciphers.rs`, `VW:src/db/models/cipher.rs`, `VW:src/config.rs` | 2027-01-02 (read for retention) |
| Encrypt direction: item key arrangement of an edit and of a new item (read) | section 21.14 | `CL:libs/common/src/vault/services/cipher.service.ts`, `SDK:crates/bitwarden-vault/src/cipher/cipher.rs` | 2027-01-02 (read) |
| Notification hub path, the access token as bearer header or query parameter, no negotiate step, `401` and the disabled `404` | section 23.1 | `VW:src/api/notifications.rs`, `VW:src/auth.rs`, `VW:src/main.rs`, `VW:src/config.rs`, `CL:libs/common/src/platform/server-notifications/internal/signalr-connection.service.ts`, `CL:libs/common/src/platform/services/default-environment.service.ts` | 2027-01-02 |
| Handshake, MessagePack framing, server ping every 15 s, client timeout 30 s, no server close frame | section 23.2 | `VW:src/api/notifications.rs` | 2027-01-02 |
| Notification type numbers, payload fields, `ContextId`, which writes announce and which do not, logout reasons | sections 23.3, 23.4 | `VW:src/api/notifications.rs`, `VW:src/api/core/ciphers.rs`, `VW:src/api/core/folders.rs`, `VW:src/api/core/accounts.rs`, `VW:src/api/core/mod.rs`, `CL:libs/common/src/enums/notification-type.enum.ts`, `CL:libs/common/src/enums/push-notification-logout-reason.enum.ts`, `CL:libs/common/src/models/response/notification.response.ts` | 2027-01-02 |
| Official client: reconnect after 2 to 5 minutes, full sync on connect, handling per type | sections 23.3, 23.7 | `CL:libs/common/src/platform/server-notifications/internal/default-server-notifications.service.ts`, `CL:libs/common/src/platform/server-notifications/internal/signalr-connection.service.ts` | 2027-01-02 |
| `GET /accounts/revision-date`: milliseconds of the last change | section 23.11 | `VW:src/api/core/accounts.rs`, `CL:libs/common/src/platform/sync/default-sync.service.ts` | 2027-01-02 |

Pin-bump rule: the pins move only in a pull request that re-checks every row of this table, updates
`references.json` and re-runs the vectors. The vectors are regenerated, against the new server,
when the `VW` pin moves: they are made on that server (section 13), so a bump that leaves `VW`
where it is has nothing to regenerate them against. Each later milestone's contract work starts by
bumping the pins.

The values of this table are watched by `scripts/upstream-watch.sh` (#19), which compares the cited
paths between the pins and the newest release tags, and exercised against a live server by the
contract test of #87 (`just live-contract`), which the `Live Contract` workflow (#20) runs daily
against the newest Vaultwarden image and the pinned one, tracking a failure in one issue.
The rows of sections 17.1 to 17.5 were first observed by that test's seeder on `1.37.5`, on
2026-12-15.

### 15.1 Verification at the current pins (2026-12-17, #103)

`CL` moved from `web-v2026.11.3` to `web-v2026.11.5` and `BW` was added. `VW` and `SDK` stayed:
`1.37.5` and `rust-v4.0.0` were still the newest releases of their repositories, so every `VW:`
and `SDK:` citation refers to the commit it was first read at.

- **Changed cited path, re-read.** Between the two `CL` pins the file list of the comparison (12
  files, below the limit at which it is cut) holds one cited path:
  `CL:libs/common/src/vault/services/cipher.service.ts`. Its change is about when the client
  decrypts its cached item views again after a write that failed, and about a failed list
  decryption no longer ending the stream. Nothing in it touches which key decrypts a cipher's
  fields (section 10.5) or how the default URI match rule is chosen (section 19.4). Both sections
  stand as written.
- **Other cited paths.** No other cited `CL` path is in that file list, so they are unchanged
  between the two pins.
- **Live run.** `just acceptance` passed on `vaultwarden/server:1.37.5`: registration, the
  authenticator second factor, the folder and cipher requests of section 17, sign-in with a TOTP
  code, `/sync`, and decryption of both KDF accounts by the real `tyr` and `tyr-agent`.
- **Vectors.** `vectors.json` is unchanged, because `VW` did not move (the pin-bump rule above);
  its tests were run again and pass.
- **Not repeated.** The observations made by hand (the remember-device token of section 7.2, the
  omitted-field answers of sections 4 to 6 and 17, the rate limit, the reuse of an older refresh
  token) keep their dates. They were made on the same server image.

No drift was found, and no contract changed.

### 15.2 Verification at the current pins (2026-12-21, #129)

No pin moved. `CL` (`web-v2026.11.5`), `SDK` (`rust-v4.0.0`) and `BW` (`v2026.11.4`) were still
the newest releases of their repositories, so every `CL:`, `SDK:` and `BW:` citation refers to the
commit it was first read at, and the paths cited from them are unchanged. Every row of the table
of section 15 outside section 20 carries the new date; the rows of section 20 keep theirs and
their "(read)" marks (#129 does not repeat the bitwarden.com observations).

**`VW` stays at `1.37.5`.** The newest release is `1.38.0` (2026-12-20, commit
`d9c15a57f626348db121e48341e2a4c6b56b5547`), 70 commits and 194 files after the pin. The bump was
tried first and not taken, which the decision of #129 provides for when drift would change code.

- **Changed cited paths, re-read.** Ten of the 14 cited `VW` paths changed: `accounts.rs`,
  `ciphers.rs`, `authenticator.rs`, `identity.rs`, `api/mod.rs`, `auth.rs`, `config.rs`,
  `cipher.rs`, `device.rs` and `two_factor.rs`. The four others (`folders.rs`, `folder.rs`,
  `ratelimit.rs`, and the `auth/two_factor.rs` path) are not in the file list of the comparison.
  The changes to `authenticator.rs`, `two_factor.rs` and `api/mod.rs` do not touch sections 7.1,
  7.2 or 17.3 (a refactor, the validation of a protected action, and a KDF upgrade done while a
  password is validated). The match number of a URI is still a number or `null` on the wire
  (sections 9 and 19.1), now in a moved block of `cipher.rs`.
- **Live run.** `just acceptance` against `vaultwarden/server:1.38.0` failed at the first step,
  the seeder's `POST /identity/accounts/register/finish`, which answered `400`. The seeder
  (`tests/live/seed.py`) sends what section 17.1 documents; the cause was not isolated, since the
  scenario needs a code change in `tyr` anyway (next point).

Drift found, that would change `tyr`'s code or the test seeder. None of it is fixed here; each
item is for a follow-up issue the maintainer files:

1. **Version header on the password grant.** `1.38.0` answers `400`, `version_header_missing`, to
   a password grant without `Bitwarden-Client-Version`, after the password check, and applies the
   floor `2026.10.1` (desktop `2026.10.2`) to an account in the newer key format, as the
   bitwarden.com server does (section 20.2). `tyr` sends no such header, so sign-in fails.
   Section 4 ("no client name or version header is needed") holds on `1.37.5` only.
   **Answered by #146 (2026-12-21)**: section 4 says it; `tyr` sends `Bitwarden-Client-Version:
   2026.10.1` on the password grant and no name header.
2. **Registration.** `register/finish` rejects the seeder's request (`400`, cause not isolated).
   The diff adds checks on the shape and on the minimum length of key strings, and a
   registration of the newer key format with its signature key pair; the PBKDF2 minimum is now
   the server's `CLIENT_KDF_ITER` setting (default 600000) instead of 100000. Sections 17.1 and
   17.2 need a new reading, and the seeder a change.
   **Answered by #147 (2026-12-21)**: sections 17.1, 17.2 and 17.5 now state each version, and
   the seeder registers both accounts on `1.37.5` and on `1.38.0`. The seeder's own password grant
   also needed the item 1 headers on `1.38.0`.
   **Update (2026-12-21, #148, observed on the `1.38.0` image)**: the cause is that the request
   carries no `keys` (a public key and a wrapped private key): the answer is `400` "PublicKey and
   WrappedPrivateKey not found in RequestModel", and the same flat body with `keys` is `200`
   (section 22.8). The same probe signed in with `Bitwarden-Client-Name` and
   `Bitwarden-Client-Version` sent, which confirms item 1.
3. **Optional `encryptedFor`.** A cipher create no longer requires it (it is rejected only when
   it names another user): section 17.5 says it is required.
   **Answered by #147 (2026-12-21)**: section 17.5 says required on `1.37.5`, optional on
   `1.38.0`; the seeder stopped sending it once the pin moved to `1.38.0` (#161).
4. **A cipher the server stores as one encrypted blob.** `1.38.0` can return a cipher whose
   `data` holds the whole content and whose `name` is `null`. `tyr`'s reader expects the
   structured fields (not tried against such an item); the version 3 cache and the write path
   (#131, #134) should know about it before they keep "every cipher as the server sent it".
   **Answered by #148 (2026-12-21)**: section 22 has the shape, the conditions and what `tyr`
   does; reading such a cipher is #152.
5. **`userDecryption` in `/sync`** is built by a shared function and its `masterPasswordUnlock` gains
   `containedKeyId`. Additive: `tyr` ignores unknown fields.
   **Noted by #147**: section 9 lists the key (read, `VW1.38`; the object was already observed on
   bitwarden.com, section 20.9).

- **Vectors.** `vectors.json` is unchanged, because `VW` did not move (the pin-bump rule above);
  its tests were run again and pass.
- **Not repeated.** As in section 15.1, the observations made by hand keep their dates.

The pin of `VW` moves in the pull request that fixes items 1 and 2 (and 4, if the cache must
read such an item first): then the vectors are regenerated on `1.38.0` and the image of
`just acceptance` and of `Live Contract` follows `references.json`. The two-day box of #129 for
regenerating the vectors was not started.

### 15.3 Verification at the new `VW` pin (2026-12-21, #149)

`VW` moved from `1.37.5` to `1.38.0` (2026-12-20, commit `d9c15a57f626348db121e48341e2a4c6b56b5547`),
now that `tyr` sends the version header (#146), the seeder registers on both versions (#147) and
the blob cipher is specified (#148). `CL` (`web-v2026.11.5`), `SDK` (`rust-v4.0.0`) and `BW`
(`v2026.11.4`) were still the newest releases of their repositories, so they did not move and
every `CL:`, `SDK:` and `BW:` citation is as it was.

- **Changed cited paths, re-read.** The comparison of the two `VW` commits has 194 files, 70
  commits. Of the 14 cited `VW` paths, 12 changed (`accounts.rs`, `ciphers.rs`, `authenticator.rs`,
  `identity.rs`, `api/mod.rs`, `auth.rs`, `config.rs`, `cipher.rs`, `device.rs`, `two_factor.rs`,
  `error.rs` and `util.rs`, the last with no line change) and `folders.rs`, `folder.rs`,
  `ratelimit.rs` and `auth/two_factor.rs` did not. Read again, against the rows of section 15:
  the second-factor provider numbers (`two_factor.rs`) are unchanged (a refactor of the WebAuthn
  migration); the authenticator flow only gains the shared password validation with the KDF
  upgrade; `identity.rs` adds the version check of section 4 on every sign-in path, and checks
  that `client_id`, `scope` and `device_type` are present, which `tyr` already sends; the error
  body of `error.rs` keeps its shape (only the cryptography error variants changed); `config.rs`
  adds `CLIENT_KDF_ITER`, whose default 600,000 is the PBKDF2 floor at registration (section
  17.2) and no new setting the fixture needs, and the rate-limit settings of section 17.7 are
  unchanged. The `/sync` field names and the URI match number of `ciphers.rs` and `cipher.rs`
  are unchanged, with one more key on a blob cipher (section 22) and `userDecryption`
  (section 9, #147).
- **Registration, sign-in and `/sync`.** Section 15.2 items 1 to 5 are answered (#146, #147,
  #148). `just acceptance` passed on `vaultwarden/server:1.38.0` for both KDF accounts: the
  seeder's registration with the key pair, the authenticator second factor, the folder and cipher
  creates, sign-in with a TOTP code and `Bitwarden-Client-Version`, `/sync`, and the CLI
  acceptance scenario by the real `tyr` and `tyr-agent`.
- **Writes.** A probe of the write rows of section 21 (the one section 21.17 describes) found
  that most rows hold and four answers differ on `1.38.0`: a missing `name` (`400`, was `422`),
  a missing `encryptedFor` on a create or an update (accepted, was `422`), and another account's
  `encryptedFor` (`400` on a create and on an update, was `422` on a create and accepted on an
  update). Section 21.17 has the table, and sections 21.2, 21.8 and 21.10 point to it. No
  decision of the write path changes, because it classifies by status and structure and always
  sends the real id.
- **Vectors.** `vectors.json` was regenerated on `1.38.0` (section 13): 88 cases, the same names
  and order, every one reproduced by an independent decryption; two test files under `crates/`
  held a copy of a cipherstring made under the old keys and were updated (section 13).
- **Not repeated.** The observations made by hand on `1.37.5` in sections 4 to 9, 17 and 21 keep
  their dates, except the rows of 21 that section 21.17 lists, and the bitwarden.com rows of
  section 20.

The rows of section 15 outside section 20 carry the date 2026-12-21, as after #129; their
citations now refer to the `1.38.0` commit. The upstream watcher issues (#143 and #144) report
this drift; a person closes them.

### 15.4 Verification at the current pins (2026-12-23, #189)

No pin moved. `VW` (`1.38.0`), `CL` (`web-v2026.11.5`), `SDK` (`rust-v4.0.0`) and `BW`
(`v2026.11.4`) were still the newest releases of their repositories (for `CL`, the newest `web-v`
release; the `desktop-v` releases are not the pinned family).

- **Cited paths.** Each of the four tags still points at the commit of section 2, and the compare
  of each pinned commit with its tag reports the two as identical, with no file. No cited path
  changed, so none was read again.
- **Table.** Every row of the table of section 15 outside section 20 carries the new date and keeps
  its "(read)" mark. The rows of section 20 keep their dates and marks (#189 does not repeat the
  bitwarden.com observations). The new date records that the pin did not move, not a new reading.
- **Live run.** `just acceptance` passed on `vaultwarden/server:1.38.0`.
- **Vectors.** `vectors.json` is unchanged, because `VW` did not move (the pin-bump rule above);
  its tests were run again and pass.
- **Not repeated.** The observations made by hand keep their dates.

No drift was found, and no contract changed.

### 15.5 Verification at the current pins (2026-12-26, #251)

No pin moved. `VW` (`1.38.0`), `CL` (`web-v2026.11.5`), `SDK` (`rust-v4.0.0`) and `BW`
(`v2026.11.4`) were still the newest releases of their repositories (for `CL`, the newest `web-v`
release; the `desktop-v` releases are not the pinned family).

- **Cited paths.** Each of the four tags still points at the commit of section 2, and the compare
  of each pinned commit with its tag reports the two as identical, with no file. No cited path
  changed, so none was read again.
- **Table.** Every row of the table of section 15 outside section 20, the rows of section 23
  included, carries the new date and keeps its "(read)" mark. The rows of section 20 keep their
  dates and marks (#251 does not repeat the bitwarden.com observations). The new date records that
  the pin did not move, not a new reading.
- **Live run.** `just acceptance` passed on `vaultwarden/server:1.38.0`.
- **Vectors.** `vectors.json` is unchanged, because `VW` did not move (the pin-bump rule above);
  its tests were run again and pass.
- **Not repeated.** The observations made by hand keep their dates.

No drift was found, and no contract changed.

### 15.6 Verification at the new `CL` pin (2027-01-02, #314)

`CL` moved from `web-v2026.11.5` to `web-v2026.11.6` (commit
`ac1849dba356e1e10116b56f9cab726541f30193`). `VW` (`1.38.0`), `SDK` (`rust-v4.0.0`) and `BW`
(`v2026.11.4`) were still the newest releases of their repositories, and the compare of each of
those three pinned commits with its tag reports the two as identical.

- **Changed cited paths, re-read.** The comparison of the two `CL` pins has 8 files, below the
  limit at which the list is cut. Two are cited paths.
  `CL:libs/common/src/vault/services/cipher.service.ts` changes when the client clears and
  decrypts its cached item views again after a save, above all a save of identical data. Nothing
  in it touches which key decrypts a cipher's fields (section 10.5), how the default URI match
  rule is chosen (section 19.4) or the key arrangement of the encrypt direction (section 21.14).
  `CL:libs/common/src/platform/sync/default-sync.service.ts` makes overlapping syncs process the
  shared response once. The revision-date check before a sync (section 23.11) is unchanged. All
  four sections stand as written.
- **Other cited paths.** No other cited `CL` path is in that file list, so they are unchanged
  between the two pins.
- **Table.** Every row of the table of section 15 outside section 20, the rows of section 23
  included, carries the new date and keeps its "(read)" mark. The rows of section 20 keep their
  dates and marks (#314 does not repeat the bitwarden.com observations).
- **Live run.** `just acceptance` passed on `vaultwarden/server:1.38.0`.
- **Vectors.** `vectors.json` is unchanged, because `VW` did not move (the pin-bump rule above);
  its tests were run again and pass.
- **Not repeated.** The observations made by hand keep their dates.

No drift was found, and no contract changed.

## 16. Document the protocol first

The Bitwarden protocol for a feature is documented here, or in that milestone's contract
document, before any issue implements API integration for it.

## 17. Fixture contracts (used by the test seeder, not by `tyr`)

`tyr` `v0.1.0` calls none of the endpoints in this section. They exist so that the live contract
test (`tests/live/`, #87) can build a throwaway fixture on a local Vaultwarden: accounts, a second
factor, a folder and login items. Section 21 governs any write path of `tyr`; nothing here
relaxes it, and nothing here is a write contract: sections 17.4 and 17.5 record what a fixture
needs, section 21 what an edit must preserve. "Observed" in this section means observed on
Vaultwarden `1.37.5` (`vaultwarden/server:1.37.5`) on 2026-12-15, by omitting each field in turn
and reading the status; the fixture itself is the proof that the whole sequence works. Statements
marked `1.38.0` were observed (the seeder's run, 2026-12-21, #147) or read on
`vaultwarden/server:1.38.0` (`VW1.38`, as in section 22; "read" means taken from its sources and
not exercised). The seeder runs unchanged on both versions: the pin stays `1.37.5`. Every
call is JSON unless stated, and the authenticated calls carry `Authorization: Bearer
<access_token>` from a section 6 sign-in. Sources are `VW:` paths at the pin of section 2.

### 17.1 Registration without mail

Two requests, no mail involved when the server has none configured:

1. `POST /identity/accounts/register/send-verification-email`, body `{"email": ...}` (`name` is
   optional). With signups allowed and no mail configured, the answer is the registration token
   itself: a JSON string when the request carries `Accept: application/json`, otherwise the same
   token as plain text. A missing `email` returns `422`. Where mail is configured and signups
   require verification, the server sends the token by mail and answers `204`; the fixture never
   runs in that mode.

2. `POST /identity/accounts/register/finish`, body:

   | Field | Value | Observed requirement |
   | :-- | :-- | :-- |
   | `email` | the account email | Required (`422` when omitted) |
   | `emailVerificationToken` | the token from step 1 | Required (`400` when omitted, "Registration is missing required parameters"; an invalid token is `400`) |
   | `masterPasswordHash` | the hash of section 10.3 | Required (`422`) |
   | `key` | the protected user key, a type 2 cipherstring (section 10.4) | Required (`422`) |
   | `kdf`, `kdfIterations`, plus `kdfMemory` and `kdfParallelism` for Argon2id | the KDF of section 5 (`0` or `1`) | `kdf` and `kdfIterations` required (`422`); see 17.2 |

   The answer is `200` with `{"object": "registerFinish"}`. A second registration of the same
   email is `400` ("Registration not allowed or user already exists").

   The asymmetric key pair is `keys`, an object with `publicKey` (the standard base64 of an RSA
   public key in SPKI DER) and `encryptedPrivateKey` (a type 2 cipherstring, under the user key,
   of the PKCS#8 DER private key). It is optional on `1.37.5`: an account registered without it
   signs in, syncs (`profile.privateKey` is `null`) and decrypts exactly as in sections 6 to 10.
   On `1.38.0` it is required: without it the answer is `400` "PublicKey and WrappedPrivateKey
   not found in RequestModel" (observed by #148, section 22.8), and with it the flat body is `200`
   (observed, #147). The seeder therefore always sends a fresh 2048-bit RSA pair, on both
   versions, so one request body works on both. Whether `1.38.0` checks anything about the pair
   beyond its presence was not tried. The official web client always sends one.

   The seeder's own password grant (section 6) carries `Bitwarden-Client-Name: cli` and
   `Bitwarden-Client-Version: 2026.11.0`, which `1.37.5` ignores and `1.38.0` requires (section
   15.2 item 1; observed, #147). These are the seeder's headers, not `tyr`'s (section 4).

   Read at the pin, not exercised: the server also accepts a newer body shape that nests the hash
   in a `masterPasswordAuthentication` object and the key in a `masterPasswordUnlock` object. The
   flat shape above is the one the seeder sends.

Sources: `VW:src/api/identity.rs` (`register_verification_email`, `register_finish`),
`VW:src/api/core/accounts.rs` (`register`, `RegisterData`), `VW:src/auth.rs` (the registration
token claims).

### 17.2 KDF parameters at registration

Registration carries the KDF parameters, so a separate request to change them is not needed. The
server enforces its own bounds, which differ from the client floor of section 12: PBKDF2 needs at
least 100,000 iterations on `1.37.5` (`400` below, observed with 99,999), and on `1.38.0` at least
the server setting `CLIENT_KDF_ITER`, default 600,000 (read; 600,000 was observed accepted, #147);
Argon2id needs `kdfIterations` of at
least 1, `kdfMemory` from 15 to 1024 (MiB) and `kdfParallelism` from 1 to 16, and both of the
last two are required (`400` when omitted, observed for memory, or outside, observed with 8 MiB).
The seeder picks values inside both the server bounds and the floor and ceiling of section 12:
600,000 PBKDF2 iterations (the `1.38.0` default, still inside the ceiling) and Argon2id with 3
iterations, 16 MiB and 2 lanes, which `1.38.0` accepted (observed, #147).

Source: `VW:src/api/core/accounts.rs` (`set_kdf_data`); on `1.38.0` the same function and the
`CLIENT_KDF_ITER` setting of `VW1.38:src/config.rs`.

### 17.3 Enabling the authenticator second factor

Two authenticated requests:

1. `POST /api/two-factor/get-authenticator`, body `{"masterPasswordHash": ...}` (section 10.3;
   required, `400` when omitted or wrong). The answer holds `authenticator.key`, a fresh base32
   seed of 32 characters (20 bytes) chosen by the server while the factor is off, and
   `userVerificationToken`, an opaque token bound to that user and that seed.
2. `POST /api/two-factor/authenticator`, body `key` (the seed), `token` (a six-digit code of that
   seed for the current window) and `userVerificationToken`; each is required (`422`). A wrong
   code, or a `key` other than the one the verification token was issued for, is `400`. The
   answer is `200` with `authenticator.enabled` true. The server then remembers the window of the
   accepted code, so the next sign-in needs a code of a later window (section 7.1).

The seed therefore comes from the server, and it is random per call. The code is RFC 6238 TOTP
over HMAC-SHA-1 with 30-second windows and six digits.

Sources: `VW:src/api/core/two_factor/authenticator.rs` (`generate_authenticator`,
`activate_authenticator`, `validate_totp_code`), `VW:src/auth/two_factor.rs`
(`validate_authenticator`), `VW:src/api/mod.rs` (`PasswordOrOtpData`).

### 17.4 Creating a folder

`POST /api/folders`, body `{"name": <type 2 cipherstring under the user key>}` (`422` when
omitted). The answer has `id`, `name`, `object` and `revisionDate`. The server does not check
that `name` is a cipherstring.

Source: `VW:src/api/core/folders.rs` (`post_folders`).

This is the fixture's view. The folder write contract (rename, delete, the answer) is section
21.12.

### 17.5 Creating a login cipher

`POST /api/ciphers`, body (camelCase):

| Field | Value | Observed requirement |
| :-- | :-- | :-- |
| `type` | `1` (login) | Required (`422`) |
| `name` | cipherstring | Required (`422`) |
| `encryptedFor` | the user id (`profile.id` of `/sync`, section 9) | Required on `1.37.5` (`422`); another user's id is `422` (section 21.10). Optional from `1.38.0` on: a create without it is accepted, only another user's id is refused (`400`), observed on the `1.38.0` image (#147, section 21.17). The seeder omits it |
| `login` | object with `username`, `password`, `totp` (cipherstrings or `null`) and `uris` (array of `{"uri": cipherstring, "match": <number or null>}`; the seeder sends a number for one URI, section 19) | Required for a login (`400` without it) |
| `key` | the wrapped item key (section 10.5) or `null` | Optional: the field may be absent, `null`, or a cipherstring |
| `folderId` | a folder id, or `null` | Optional |
| `notes` | cipherstring or `null` | Optional |
| `fields`, `favorite`, `reprompt` | `[]`, `false`, `0` | Optional; sent for parity with the web client |

The seeder omits `encryptedFor` since the `VW` pin moved to `1.38.0` (#149, #161); `1.37.5` needs
it, so a seeder run against that image fails with `422`.

The answer is `200` with the cipher, including its `id`. Observed: the server accepts a cipher
with `key: null`, whose fields are then under the user key (section 10.5), and does not check
that any field is a cipherstring. Section 13 notes that no official client creates the
`key: null` form today, so a later server may refuse it; the seeder reports that as a seeding
failure.

Source: `VW:src/api/core/ciphers.rs` (`post_ciphers`, `CipherData`); for `1.38.0` the same
function in `VW1.38`.

This is the fixture's view, and what the seeder needs, not what an edit must preserve: the full
body of a create and of an update, and what each absent field does, are sections 21.2 to 21.5.

### 17.6 How the seeder builds what it sends

All of it follows sections 10 and 11, written independently of `tyr-crypto`:

- The master key, the master password hash and the stretched master key are those of sections
  10.1, 10.3 and 10.4.
- The user key is 64 random bytes, wrapped as a type 2 cipherstring under the stretched master
  key; the result is the `key` of 17.1.
- An item key is 64 random bytes, wrapped as a type 2 cipherstring under the user key; it is the
  `key` of 17.5, and the fields of that cipher are type 2 under the item key.
- A cipher with `key: null` has its fields type 2 under the user key. Folder names are always
  under the user key.
- Every type 2 string has a fresh random 16-byte IV, PKCS#7 padding and a MAC over the IV and
  the ciphertext (section 11).
- One cipher per account is a blob (section 22, #177): `POST /api/ciphers` with `type` `1`,
  `data`, `folderId`, `key`, `favorite` and `reprompt`, and no `name` or `login`. `data` is built
  from section 22.6 with an AES-256-GCM content-encryption key and the seeder's own CBOR encoder.
  The wrapping key is an item key on the PBKDF2 account and the user key (`key` `null`) on the
  Argon2id one.

### 17.7 Container settings the fixture relies on

| Variable | Value | Why |
| :-- | :-- | :-- |
| `SIGNUPS_ALLOWED` | `true` (the default) | 17.1 needs signups open; `SIGNUPS_VERIFY` stays `false` and no mail is configured |
| `LOGIN_RATELIMIT_SECONDS`, `LOGIN_RATELIMIT_MAX_BURST` | `1`, `1000` | The default allows a burst of ten sign-in requests a minute (section 6); the test signs in many times from one address |
| `UNAUTHENTICATED_RATELIMIT_SECONDS`, `UNAUTHENTICATED_RATELIMIT_MAX_BURST` | `1`, `1000` | `1.38.0` limits prelogin and other routes that need no session apart from sign-in, by default to a burst of 50 and then one a minute (read, `VW1.38:src/ratelimit.rs` and `src/config.rs`; a `429` on prelogin observed, #177); the test's clients prelogin more often than that |
| `DATA_FOLDER` (the `/data` volume of the image) | a tmpfs mount, no volume | The fixture lives only as long as the container |

Source: `VW:src/config.rs` (the settings above) and `VW:src/ratelimit.rs`.

## 18. Item TOTP secret formats

`tyr item totp` (#38) prints the current code of a login item's TOTP secret, and the agent computes
it (#92; `ipc-contract.md` section 6.15). The decrypted secret is the text an official client stores
in the item's TOTP field. This section states which texts `tyr` accepts, how it turns them into a
code, and where it is stricter than the official clients. Verified on 2026-12-16 at the pins of
section 2. The server only stores the cipherstring; it never reads the secret, so there is no
server behaviour to document.

### 18.1 What the references do

- `CL:libs/common/src/vault/services/totp.service.ts` does no parsing: it hands the stored text
  to the SDK once a second.
- `SDK:crates/bitwarden-vault/src/totp.rs` does the work. It lowercases the whole text, then
  recognizes `otpauth://` (query parameters `secret`, `algorithm`, `digits`, `period`, `issuer`,
  a label that may hold `issuer:account`), the prefix `steam://` followed by a Base32 key, and
  anything else as a bare Base32 key. A missing algorithm, digits or period, or one that does not
  parse, becomes the default (SHA-1, 6 digits, 30 seconds); digits are clamped to 0 to 10 and a
  period below 1 becomes 1. A missing `secret` is an error. The Base32 reader upper-cases the text
  and skips every character outside the alphabet. The counter is the Unix time divided by the
  period, as 8 bytes big-endian; the code is the dynamic truncation of the HMAC digest (RFC 4226
  section 5.3, 31 bits) reduced modulo ten to the digits. The Steam form uses HMAC-SHA-1 and the
  same truncation, then emits 5 characters: each is the value modulo 26 as an index into
  `23456789BCDFGHJKMNPQRTVWXY`, the value being divided by 26 after each character.
- The alphabet and its order above are the ones `tyr` uses; the references agree with the
  independent script that produced the known answers (`TM-LEAK-7`: synthetic secrets only).

### 18.2 What `tyr` accepts

After trimming ASCII white space at both ends of the decrypted text, exactly these forms:

| Form | Recognized by | Algorithm | Digits | Period |
| :-- | :-- | :-- | :-- | :-- |
| Bare Base32 key | anything without a `://` | SHA-1 | 6 | 30 s |
| `otpauth://totp/<label>?secret=<Base32>&...` | the prefix, compared without regard to case | `algorithm`: `SHA1` (default), `SHA256`, `SHA512`, without regard to case | `digits`: 6, 7 or 8 (default 6) | `period`: a decimal from 1 to 86400 (default 30) |
| `steam://<Base32>` | the prefix, compared without regard to case | SHA-1 | 5 characters of the Steam alphabet | 30 s |

- **Base32** is the RFC 4648 alphabet: letters of either case; ASCII spaces and `-` are removed;
  trailing `=` padding is optional. Any other character, an impossible length, or a key of zero
  bytes is refused.
- **`otpauth`**: the query is split on `&` and `=`, and values are percent-decoded. `secret` is
  required. Unknown parameters (`issuer` and others) and the label are ignored. One of the four
  known parameters given twice is refused. A value that is empty or out of range is refused.
- **Steam**: RFC 4226 truncation over the 30-second counter, then five characters as in 18.1.
- **Code**: counter `T = floor(unix_seconds / period)` as 8 bytes big-endian; HMAC with the key;
  dynamic truncation to 31 bits; the value modulo `10^digits`, left-padded with zeros (RFC 6238
  over RFC 4226). The seconds remaining are `period - (unix_seconds mod period)`, from `period`
  down to 1.

### 18.3 Where `tyr` is stricter

Anything else is "not supported": `otpauth://hotp/`, another scheme, an unknown algorithm, digits
outside 6 to 8, a period of 0 or above 86400, bad Base32, text that is not UTF-8. The official
clients fall back to defaults in several of these cases, skip bad Base32 characters and clamp
digits and period; `tyr` does not, because a wrong code that looks right is worse than an error.
Secrets that only work in the official apps through those fallbacks are therefore refused.

### 18.4 Known answers

The known answers of #92 were computed with an independent script that first reproduced RFC 6238
Appendix B; they are tests of `tyr-otp` and the agent, not committed vectors. The two bare keys are
the TOTP secrets of `vectors.json` (`field_decrypt_item_key_totp_secret_*`).

Source: `SDK:crates/bitwarden-vault/src/totp.rs`, `CL:libs/common/src/vault/services/totp.service.ts`.

## 19. URI match rules

`tyr item get`, `tyr item totp` and `tyr item list` (#47) select login items by a URL, and the
agent decides which items match (`ipc-contract.md` section 6.13). This section states the rules
`tyr` applies, in our own words, and where it differs from the official clients. Verified on
2026-12-17 at the pins of section 2; nothing was copied. The server stores the rule of each URI as
sent and never evaluates it, so the rules are client behaviour only.

### 19.1 The rule of a URI

Each URI of a login has an optional `match`: a number on the wire, or `null`.

| Number | Rule | Meaning |
| :-- | :-- | :-- |
| `null` | the default rule | The client's default (section 19.4) |
| 0 | base domain | The registrable domain of both sides is equal |
| 1 | host | The host, with its port when it is not the default one, is equal |
| 2 | starts with | The target text starts with the stored text |
| 3 | exact | The two texts are equal |
| 4 | regular expression | The stored text, as a pattern, is found in the target, ignoring case |
| 5 | never | No target matches |

Any other number has no rule in the references' list (section 19.3 says what `tyr` does with it).

Source: `CL:libs/common/src/models/domain/domain-service.ts` (the numbers),
`CL:libs/common/src/vault/models/view/login-uri.view.ts` (the rules).

### 19.2 Matching an item

- An item matches a target when at least one of its URIs matches it. An item with no URI never
  matches. A stored URI that is empty, or an empty target, never matches.
- Rule numbers 2, 3 and 4 compare the text as stored and as typed: no trimming, no case folding
  (except the pattern's own ignore-case flag).
- Base domain (0): both texts are reduced to a registrable domain, and the two must be equal. The
  text is trimmed, then read as a URL; a text without `://` that contains a `.` is read as if
  `http://` preceded it; any other text without `://` has no host. `data:` and `about:` texts have
  no domain. The host `localhost` and an IP address are their own domain. Any other host
  reduces to the public suffix of the Public Suffix List (private section included, so
  `a.github.io` and `b.github.io` are different domains) plus the one label before it; a host that
  is itself a public suffix has no domain and never matches. A text with no domain never
  matches. A saved internationalised name and its punycode form are the same domain.
- One exception, kept from the reference: a URI whose domain is `google.com` does not match a
  target whose host (with its port) is `script.google.com`.
- Host (1): the host of each text is read as above (trimmed, `http://` assumed when there is no
  `://` and a `.`); both must exist and be equal. The port is part of the host unless it is the
  default one of the scheme, as the WHATWG URL standard defines.
- Regular expression (4): a pattern that is not valid never matches; no error is reported.
- Never (5) is not overridden for any command of `tyr`.

Source: `CL:libs/common/src/vault/models/view/login-uri.view.ts` (`matchesUri`, `matchesDomain`),
`CL:libs/common/src/vault/models/view/login.view.ts` (any URI of the item),
`CL:libs/common/src/platform/misc/utils.ts` (`getDomain`, `getHost`, `getUrl`).

### 19.3 Where `tyr` differs

- **Regular expressions** run on the Rust `regex` crate (linear time, bounded program size), not on
  a JavaScript engine. Syntax only JavaScript has (look-around, back-references) does not compile
  and so never matches.
- **A `match` number outside 0 to 5** never matches. The reference falls back to the default rule.
- **Equivalent domains** (the account's global and custom lists) are not applied: base domain
  compares registrable domains only. `/sync` keeps `excludeDomains=true` and nothing of `domains`
  is stored.
- **No organization policy** can set the default rule (organizations are out of scope).
- **The default rule** is `tyr`'s own configuration (section 19.4); it can be `never`, but never
  `regular expression`.
- **The public suffix list** is the one compiled into the pinned `psl` crate, so a suffix added
  after that release is unknown until the crate is bumped.

### 19.4 The default rule

A URI with `match` `null` uses the default rule. The official clients keep it as a local setting
of each client, base domain unless the user changed it, and an organization policy can override
it (`CL:libs/common/src/autofill/services/domain-settings.service.ts`,
`CL:libs/common/src/vault/services/cipher.service.ts`). `tyr` keeps it in its configuration file
as `cli.default_uri_match` (`cli-surface.md` section 13.2), base domain by default, and the
command sends it with the request.

### 19.5 Known answers

The tests of `tyr-uri-match` hold one case per rule and per difference above; they were written
from this section, not copied. No vector file is committed.

## 20. bitwarden.com (US and EU)

What the official cloud demands beyond sections 4 to 9, for prelogin, the password grant, refresh
and `/sync` (#110, part of #42). Nothing here is implemented; #111, #112 and #114 implement
against it.

How to read this section:

- **Observed** means observed on bitwarden.com on 2026-12-19, with three throwaway accounts made
  that week ([`docs/live-accounts.md`](../live-accounts.md)): one with TOTP in each region and one
  without a second factor in the US. The region is stated where the two differ. Requests were
  made by an uncommitted probe that printed status codes, header names, and the key names and
  value types of each body; section 20.13 lists the runs. Every example below is synthetic
  (`TM-LEAK-7`).
- **Read** means read in `BW` or `CL` at the pins of section 2 and not observed.
- bitwarden.com runs a newer server than the `BW` pin and has a layer in front of it that the pin
  does not show (section 20.2). Where the two disagree, the observation is what is recorded.
- Some observations needed a version number above the floor of section 20.2. The probe borrowed
  one for measurement; nothing here proposes that `tyr` does.

Outcome for decision D7 of #42: **bitwarden.com does not accept `tyr`'s own version for the
accounts it creates today.** A new account is rejected below client version `2026.10.1`
(section 20.2), and its keys are in a format `tyr` does not read (section 20.11). The US region
also rejects the client name `tyr`. Section 20.12 lists what this means for the later issues.

### 20.1 Hosts

Each region has three hosts. The paths carry no `/identity` or `/api` prefix, unlike Vaultwarden,
where one origin serves everything.

| Region | Vault (the URL a person types) | Identity | API |
| :-- | :-- | :-- | :-- |
| US | `https://vault.bitwarden.com` | `https://identity.bitwarden.com` | `https://api.bitwarden.com` |
| EU | `https://vault.bitwarden.eu` | `https://identity.bitwarden.eu` | `https://api.bitwarden.eu` |

| Request | Host | Path |
| :-- | :-- | :-- |
| prelogin | identity | `POST /accounts/prelogin` |
| password grant, refresh | identity | `POST /connect/token` |
| `/sync` | API | `GET /sync` |
| resend of the new-device code (section 20.6) | API | `POST /accounts/resend-new-device-otp` |

The first three rows are observed on both regions; the last is read. The host table is the
official client's (`CL:libs/common/src/platform/services/default-environment.service.ts`).

### 20.2 Client headers and the version floor

| Header or field | Prelogin | Password grant | Refresh | `/sync` |
| :-- | :-- | :-- | :-- | :-- |
| `Bitwarden-Client-Version` | not required (EU); see below (US) | **required**, and it must pass the floor | not required | not required |
| `Bitwarden-Client-Name` | not required (EU); see below (US) | not required; `tyr` is rejected in the US | not required | not required |
| `Device-Type`, `Device-Identifier` headers | not required | not required | not required | not required |
| `User-Agent: tyr/<version>` | accepted | accepted | accepted | accepted |
| `client_id` (form) | - | **required**, an official identifier | sent as `cli` | - |

All cells are observed, on both regions unless a region is named.

**The version header.** On the password grant the server reads `Bitwarden-Client-Version` as a
dotted number. Observed on both regions, after a correct password:

- header absent, or a value that is not a dotted number: `400`, `error: version_header_missing`;
- `0.2.0` or `2026.10.0`: `400`, `error: invalid_client_version`;
- `2026.10.1`: the request goes on (second factor, then success).

The floor exists for an account whose keys are in the newer format of section 20.11, and all
three accounts, made in December 2026, are. Read: the floor is `2026.10.1`, or `2026.10.2` when
the device type is a desktop one, and an account in the older format has no floor, only the
requirement that the header is present and parses. No account in the older format was available,
so that half is not observed.

The check runs after the password check, so a wrong password never shows either answer, and
before the second factor, so an outdated client is told before it is asked for a code.

**The client name.** `BW` at the pin does not read `Bitwarden-Client-Name` for these requests
(read). Observed on the EU: a password grant with the name `tyr` and a passing version signs in.
Observed on the US: the same request answers `429` with an empty body and no content type, six
times out of six, while it signs in with no name header or with the name `cli`, in the same
minute. A name header without a version header reaches the server (`version_header_missing`). So
the US region has a rule, in front of the server of the pin, that turns away a client name it
does not know.

**US prelogin depends on the same two headers.** Observed on the US only: prelogin answers
truthfully when both a name and a version header are present (any values, `tyr` and `0.2.0`
included). Without both, it answers `kdf` 0 with 600000 iterations, in the older body shape of
section 5, both for a made-up address and for an account that uses Argon2id. A client that trusts
that answer derives the wrong hash and is told its password is wrong. The EU answers truthfully
whatever the headers.

Together, on the US: the name `tyr` is needed for a truthful prelogin and is refused on the
password grant. The probe sent the name on prelogin and left it out of the password grant.

**`client_id`.** Observed (EU): `client_id=tyr` answers `400` with `error: invalid_client`, and
an omitted `client_id` answers `400` with `error: invalid_request`, both before the password is
checked. `cli` is one of the identifiers the server registers (read). Section 4 already sends it.

**The other form fields.** With a wrong password, omitting `scope`, `deviceType`, `deviceName` or
`deviceIdentifier`, or sending `scope=api` or `deviceType=999`, gives the wrong-password answer
(observed, EU): the password is checked first. Read: with a correct password, a missing or
unparsable device field answers `device_error` (section 20.6), and a device identifier may be at
most 50 characters.

Sources: `BW:src/Identity/IdentityServer/RequestValidators/ClientVersionValidator.cs`,
`BW:src/Identity/IdentityServer/RequestValidators/BaseRequestValidator.cs` (the order of the
checks), `BW:src/Core/Context/CurrentContext.cs` (which headers are read),
`BW:src/Core/KeyManagement/Constants.cs` (the floor), `BW:src/Core/Entities/User.cs`,
`BW:src/Core/Entities/Device.cs`, `BW:src/Identity/IdentityServer/StaticClientStore.cs`,
`CL:libs/common/src/services/api.service.ts` (the headers the official client sends).

### 20.3 Prelogin

Request as in section 5, on the identity host. The same handler also answers
`POST /accounts/prelogin/password` (read; the older path is marked for replacement, with no end
date).

Answer (observed): the four fields of section 5, plus `kdfSettings` (an object with `kdfType`,
`iterations`, `memory`, `parallelism` holding the same values) and `salt`.

```json
{
  "kdf": 1,
  "kdfIterations": 6,
  "kdfMemory": 32,
  "kdfParallelism": 4,
  "kdfSettings": { "kdfType": 1, "iterations": 6, "memory": 32, "parallelism": 4 },
  "salt": "person@example.invalid"
}
```

- **A new account uses Argon2id with 6 iterations, 32 MiB and 4 lanes** (observed, all three
  accounts, none of which changed its settings). This is inside the floors and ceilings of
  section 12. PBKDF2 is no longer what a new account gets.
- **`salt`** was the lower-cased address for each of the three accounts (observed). For an unknown
  address it was that address or `null` (observed). Read: the server intends to return a salt
  that is not the address one day. Section 10.1 derives the salt from the address, so a `salt`
  string that is not the normalized address must stop the sign-in as "not understood" (proposed
  for #111) instead of deriving a key that cannot be right.
- **An unknown address** gets a made-up answer that stays the same for that address (observed,
  twice each). On the EU the made-up numbers differ between addresses (PBKDF2 with 5000 or 100000
  iterations, Argon2id 3/64 MiB/4 were seen); on the US the one seen equalled the new-account
  default. As in section 5, nothing may be inferred from prelogin, and a made-up answer can be
  below the floors of section 12: an account of the other region (section 20.7) can be refused
  for its KDF before any password is sent.
- The four top-level fields are marked for removal in favour of `kdfSettings` (read).

Sources: `BW:src/Identity/Controllers/AccountsController.cs`,
`BW:src/Identity/Models/Response/Accounts/PasswordPreloginResponseModel.cs`.

### 20.4 Password grant

Request as in section 6, on the identity host, with the version header of section 20.2.

Success (`200`, observed on both regions): the keys of section 6, with these differences.

- `expires_in` is 3600.
- `Key` is a type 2 cipherstring; `PrivateKey` is a **type 7** string.
- `AccountKeys` holds `publicKeyEncryptionKeyPair` (`publicKey`, `signedPublicKey`,
  `wrappedPrivateKey`), `signatureKeyPair` (`verifyingKey`, `wrappedSigningKey`) and
  `securityState` (`securityState`, `securityVersion`).
- `UserDecryptionOptions` holds `HasMasterPassword` and `MasterPasswordUnlock`, an object with
  `Kdf` (`KdfType`, `Iterations`, `Memory`, `Parallelism`), `MasterKeyEncryptedUserKey` (type 2)
  and `Salt`. Read: `Key` is on its way out in favour of `MasterKeyEncryptedUserKey`.
- There is no `TwoFactorToken` unless one was asked for (section 20.5).

Wrong password, or an address the region does not know (`400`, observed):

```json
{
  "error": "invalid_grant",
  "error_description": "invalid_username_or_password",
  "ErrorModel": { "Message": "(text, not used)", "Object": "error" }
}
```

There is no lower-case `message` and no `errorModel`, unlike section 6. The `error_description`
value is not in `BW` at the pin (the deployed server is newer). Read: every failed attempt is
answered about two seconds late.

Rate limit. Read: the pinned configuration allows ten requests a minute to the token endpoint for
one address. It was not reached: nine password grants in a little over a minute were all answered
(observed, EU). The only `429` seen is the one of section 20.2.

Sources: `BW:src/Identity/IdentityServer/RequestValidators/BaseRequestValidator.cs`,
`BW:src/Identity/IdentityServer/RequestValidators/ResourceOwnerPasswordValidator.cs`,
`BW:src/Identity/appsettings.json`.

### 20.5 Second factor and remember-device

Second factor required (`400`, observed, EU): `error: invalid_grant`,
`error_description: Two factor required.`, `TwoFactorProviders` (`["0"]`), `TwoFactorProviders2`
(`{"0": null}`) and a `MasterPasswordPolicy` object. Section 7.1 holds, and section 8.1's row
matches it unchanged.

A wrong code, and provider 1 asked of an account that only has TOTP (`400`, observed, EU): the
body of a wrong password in section 20.4, with a different text. Structurally a wrong code and a
wrong password are the same answer; section 8.1 already tells them apart by whether a code was
sent. On Vaultwarden the wrong provider gave "second factor required" again (section 7.1); both
are `wrong_totp_code` under section 8.1.

Remember-device (observed, EU), confirming section 7.2 and adding to it:

- `twoFactorRemember=1` with a valid code adds `TwoFactorToken` to the success body: a string of
  about 620 characters that begins with `BwTwoFactorRemember_`. Storage must not assume a short
  value.
- Presenting it as `twoFactorProvider=5` with the same `deviceIdentifier` signs in. **No new
  token comes back**, even when `twoFactorRemember=1` is sent again: a remember sign-in does not
  renew itself (read: by design).
- With another `deviceIdentifier`, or with one character changed, the answer is "second factor
  required", not an error of its own. Read: an expired token gets the same answer. So a client
  that presented a token and is asked for a second factor again must drop the token and ask for
  the code.
- **Expiry** (read, not observed): 30 days from issue, by the server's default setting. The token
  also stops working when the account's security stamp changes, or when the server's record of
  that device's token does.
- Read: tokens in an older format are still accepted for now and are answered with a replacement
  token in the same success body. A client that sent provider 5 must therefore store a
  `TwoFactorToken` if one comes back, and must not rely on one coming back.

Sources: `BW:src/Identity/IdentityServer/RequestValidators/TwoFactorAuthenticationValidator.cs`,
`BW:src/Identity/IdentityServer/RequestValidators/BaseRequestValidator.cs`,
`BW:src/Core/Auth/Models/Business/Tokenables/TwoFactorRememberTokenable.cs`,
`BW:src/Core/Auth/UserFeatures/TwoFactorAuth/Implementations/ValidateTwoFactorRememberTokenQuery.cs`,
`BW:src/Core/Settings/GlobalSettings.cs` (the lifetime).

### 20.6 New-device verification

**Read, not observed.** On 2026-12-19 the account without a second factor was signed in from a
device identifier the server had never seen, and it was accepted without a code: the account was
less than a day old. #112 observes this section before it relies on it.

When it is asked. All of these must hold:

- the request is a password grant, and the account needs no second factor and no SSO;
- the account has not turned the check off (`verifyDevices` in the `/sync` profile);
- the account is at least 24 hours old and already has one saved device;
- the `deviceIdentifier` is not one of the account's devices.

**It is never asked together with TOTP**: an account that needs a second factor skips the check,
and the second factor is checked first. S2's rule for a third `--password-stdin` line (a TOTP
code and a device code in one run) is therefore not needed.

The answer is `400`:

```json
{
  "error": "device_error",
  "error_description": "(text, not used)",
  "ErrorModel": { "Message": "(text, not used)", "Object": "error" }
}
```

The server mails a code to the account's address each time it gives this answer, so a client
that repeats the request without a code sends another mail. The code is valid for 15 minutes and
belongs to the device identifier it was issued for.

The client repeats the same request with one more form field, `newDeviceOtp`, and the same
`deviceIdentifier`. A wrong code, or an empty one, is answered `400` with `error: device_error`
again. A right one saves the device and the sign-in goes on; the next sign-in from that
identifier asks nothing.

Three answers share `error: device_error`: a code is required, the code is wrong, and no device
information was sent. Only their text differs, and the official client matches on that text
(`CL:libs/common/src/services/api.service.ts`). `tyr` does not need to (section 20.10): it
always sends the device fields, so `device_error` to a request without `newDeviceOtp` means a
code is required, and to a request with one it means the code was wrong.

Resend: `POST /accounts/resend-new-device-otp` on the API host, without a bearer, JSON body with
`email` and `masterPasswordHash`, and the `Device-Identifier` header. It answers an empty `200`
whether or not the address and hash were right, so the client cannot learn whether a mail left.
Repeating the password grant without a code has the same effect and a checkable answer.

Sources: `BW:src/Identity/IdentityServer/RequestValidators/DeviceValidator.cs`,
`BW:src/Identity/IdentityServer/RequestValidators/BaseRequestValidator.cs`,
`BW:src/Core/Auth/Services/Implementations/NewDeviceVerificationOtpStore.cs`,
`BW:src/Api/Auth/Controllers/AccountsController.cs`,
`CL:libs/common/src/auth/models/request/identity-token/password-token.request.ts`,
`CL:libs/auth/src/angular/new-device-verification/new-device-verification.component.ts`.

### 20.7 An account of the other region

Observed with the US TOTP account's address and password given to the EU hosts:

- prelogin answers `200` with made-up numbers for that address (PBKDF2 with 5000 iterations, not
  the account's Argon2id), as for any unknown address (section 20.3);
- the password grant answers the wrong-password body of section 20.4.

Nothing in either answer says "wrong region". It is `wrong_password`, unless the made-up KDF
numbers are refused first under section 12. The message for `wrong_password` on a cloud server
can name the other region as a thing to check; that wording belongs to #111 and the CLI surface.

### 20.8 Captcha

**bitwarden.com no longer issues a captcha** (decision D5 of #42: #117 records it as out of
scope).

- Read: the word does not occur under `src/Identity`, `src/Core`, `src/Api` or `src/SharedWeb` of
  `BW` at the pin, nor under `libs/common/src`, `libs/auth/src` or `apps/cli/src` of `CL`.
- Observed (US, the account without a second factor): five wrong passwords in a row each got the
  wrong-password body of section 20.4, with no captcha field, and the right password then signed
  in.

### 20.9 Refresh and `/sync`

Refresh (observed, both regions): the request of section 8, on the identity host, needs no client
header. The success body has the five keys of section 8, with `expires_in` 3600. **The refresh
token that comes back is the one that was sent**: it is not replaced on use, unlike Vaultwarden.
A token that was never issued answers `400` with `error: invalid_grant` and nothing else, as in
section 8.1. Read: the command-line client's refresh token lapses after 30 days without use.

`/sync` (observed, both regions): `GET /sync` on the API host with the bearer, and no client
header needed. A bearer that was never issued, or none, answers `401` with an empty body and no
content type.

Top-level keys: `ciphers`, `collections`, `domains`, `folders`, `object`, `policies`,
`policiesNew`, `profile`, `sends`, `userDecryption`. In `profile`, `key` is type 2 and
`privateKey` is type 7, and `accountKeys` repeats section 20.4's object in `camelCase`.
`userDecryption` holds `masterPasswordUnlock` (`kdf`, `masterKeyEncryptedUserKey`, `salt`,
`containedKeyId`) and `userKeyId`.

Not observed: the shape of a cipher or a folder. The accounts held no item on 2026-12-19, so
whether an item of a new account uses the cipherstring type of section 11 is unknown
(section 20.11).

Read: the server leaves out item types the client's version does not know. With no version
header, or a low one, SSH key items and the item types added after them are missing from the
answer. `tyr` read login items only until `v0.5.0`; from `v0.6.0` it sends the header on `/sync`
to receive SSH key items (section 24.2).

Sources: `BW:src/Identity/IdentityServer/RequestValidators/CustomTokenRequestValidator.cs`,
`BW:src/Identity/IdentityServer/StaticClientStore.cs`,
`BW:src/Api/Vault/Controllers/SyncController.cs`.

### 20.10 Classifying the new answers

Decision D6 of #42: a new answer is told apart by status and a field, never by text, and none may
fall through to `wrong_password`. Every answer of this section can be:

| Request | Answer | Result | Seen |
| :-- | :-- | :-- | :-- |
| password grant | `400` with `error` = `version_header_missing` | not understood (`tyr` sent no version: a defect); superseded by section 8.1 (#163): the server refuses this client version | observed |
| password grant | `400` with `error` = `invalid_client_version` | the server refuses this client version | observed |
| password grant | `400` with `error` = `invalid_client` or `invalid_request` | not understood | observed |
| password grant without `newDeviceOtp` | `400` with `error` = `device_error` | a device code is required | read |
| password grant with `newDeviceOtp` | `400` with `error` = `device_error` | the device code is wrong | read |
| password grant with provider 5 | `400` whose body has a `TwoFactorProviders` array | the remember token is no longer valid: drop it, ask for the code | observed |
| password grant | `400` with `error` = `invalid_grant`, no `TwoFactorProviders` | `wrong_password`, or `wrong_totp_code` when a code was sent (section 8.1 unchanged) | observed |
| password grant (US) | `429`, empty body | rate limited (section 8.1 unchanged); also what an unknown client name gets | observed |
| prelogin | `200` whose `salt` is a string other than the normalized address | not understood | read |
| `/sync` | `401`, empty body | section 8: refresh once, retry once | observed |

**Proposed amendment of section 8.1, before #111 starts.** Today the row "password grant without
a code, any other `400`" gives `wrong_password`. On bitwarden.com that row would swallow
`invalid_client_version`, `version_header_missing` and `device_error`. The amendment adds the
rows above ahead of it, each keyed on the string value of `error`. No text is matched anywhere.

Its risk: the catch-all stays, because Vaultwarden's wrong-password body has an empty `error`
(section 6), so an `error` value the server adds later is still read as `wrong_password` until
this table learns it. Narrowing the catch-all to "`error` is empty or `invalid_grant`", with
every other value "not understood", removes that risk and is the stricter choice; #111 decides
between the two and records it in section 8.1.

The exit codes and error names for "refuses this client version", "device code required" and
"device code wrong" belong to the CLI surface document (#111, #112).

### 20.11 Account encryption of new accounts

Observed on all three accounts, in the password-grant answer and in `/sync`:

- the private key is a type 7 string, where section 11 lists types 3 to 7 as known and not
  accepted;
- the account has a signature key pair and a signed security state, with a `securityVersion`;
- the user key is still delivered as a type 2 cipherstring under the stretched master key
  (`Key`, `MasterKeyEncryptedUserKey`), so the unwrap of section 10.4 applies to its outer layer.

Read: this is the "V2" account encryption, and it is what the version floor of section 20.2
protects. The server decides it from the shape of the private key and the security version.

Not determined by this spike: what the unwrapped user key is for such an account (section 10.4
expects 64 bytes: an encryption key and a MAC key), and which cipherstring type its items and
folders use. The probe never decrypted anything and the vaults were empty. Until that is
documented from `SDK` and verified with vectors, section 10 and section 11 cannot be assumed to
hold for an account made on bitwarden.com today.

Source: `BW:src/Core/Entities/User.cs`.

### 20.12 What the later issues need

Decision D7 of #42 stops #111, #112, #114, #115 and #116 until the epic is planned again. The
facts the new plan has to deal with:

1. **The version floor.** A new account needs `Bitwarden-Client-Version` at or above `2026.10.1`.
   `tyr` sends its own version or none (section 4), so it is refused. An account in the older
   format would only need the header to be present, but none could be made to check.
2. **The key format.** Passing the floor is not enough: section 20.11 has to be answered first,
   and it may add cryptography that the threat model's crate allowlist does not cover.
3. **The US client-name rule.** `tyr` must not send `Bitwarden-Client-Name` on the US password
   grant, and US prelogin lies without both headers (section 20.2). The rule is not in `BW`; it
   can change without a release.

If the epic goes on, by an exception to section 4 or otherwise:

- **#111**: the host table of section 20.1 for decision D3; the version header on the password
  grant; Argon2id as the usual KDF; the `salt` rule of section 20.3; the amendment of
  section 20.10 written into section 8.1; refresh tokens that do not change; `401` with an empty
  body. Captcha needs nothing (section 20.8).
- **#112**: section 20.6, observed first, on an account older than a day; no third
  `--password-stdin` line; one mail per attempt without a code, so no automatic retry.
- **#114**: section 20.5: a token of 620 characters or more, 30 days, not renewed by use, dropped
  when "second factor required" answers it, replaced when a success body carries a new one.
- **#116**: two sign-ins a week are far below the rate limit of section 20.4. Whether the three
  accounts may exist at all is open ([`docs/live-accounts.md`](../live-accounts.md)).
- **#117**: captcha is out of scope (section 20.8); the roadmap's `v0.2.0` scope still names it.

### 20.13 Record of the live runs

All on 2026-12-19, from one address, with `User-Agent: tyr/0.2.0`, `client_id=cli`,
`deviceType=25` and `deviceName=tyr`. "V" is the `Bitwarden-Client-Version` value, "N" the
`Bitwarden-Client-Name` value.

| Region, account | Request | Headers | Status and discriminator |
| :-- | :-- | :-- | :-- |
| US and EU, TOTP | password grant, right password | none; N `tyr` only; V `tyr` | `400` `version_header_missing` |
| US and EU, TOTP | password grant, right password | V `0.2.0` | `400` `invalid_client_version` |
| EU, TOTP | password grant, right password and code | V `0.2.0`, N `tyr`; V `2026.10.0`, N `tyr` | `400` `invalid_client_version` |
| EU, TOTP | password grant, right password and code | V `2026.10.1`, N `tyr` | `200` |
| US, TOTP | password grant, right password and code | V `2026.10.1`; V `2026.10.1`, N `cli` | `200` |
| US, TOTP | password grant, right password and code | V `0.2.0` or `2026.10.1`, N `tyr` | `429`, empty body (6 of 6) |
| US, TOTP and a made-up address | prelogin | none; V only; N only (made-up address) | `200`, PBKDF2 600000, older shape |
| US, three addresses and a made-up one | prelogin | V and N, any values | `200`, Argon2id 6/32/4, `kdfSettings`, `salt` |
| EU, TOTP | prelogin | none; V only; V and N | `200`, Argon2id 6/32/4, `kdfSettings`, `salt` |
| EU, TOTP | password grant, no code | V `2026.10.1` | `400` with `TwoFactorProviders` |
| EU, TOTP | password grant, wrong code; provider 1 | V `2026.10.1` | `400` `invalid_grant`, no `TwoFactorProviders` |
| EU, TOTP | password grant, code and `twoFactorRemember=1` | V `2026.10.1` | `200` with `TwoFactorToken` |
| EU, TOTP | password grant, provider 5, same device (with and without `twoFactorRemember=1`) | V `2026.10.1` | `200`, no `TwoFactorToken` |
| EU, TOTP | password grant, provider 5, other device; altered token | V `2026.10.1` | `400` with `TwoFactorProviders` |
| EU, TOTP | password grant, wrong password, each form field omitted or changed | V `0.2.0` | `400` `invalid_grant`; `invalid_request` without `client_id`; `invalid_client` for `client_id=tyr` |
| US and EU, TOTP | `/sync` | none; V `0.2.0`; V `2026.10.1` | `200` |
| US and EU, TOTP | `/sync`, unknown bearer; no bearer | none | `401`, empty body |
| US and EU, TOTP | refresh | none; V `0.2.0` | `200`, same refresh token |
| US and EU, TOTP | refresh, unknown token | none | `400` `invalid_grant` |
| EU, with the US TOTP account's credentials | prelogin, then password grant | V `2026.10.1` | `200` made-up PBKDF2 5000; `400` `invalid_grant` |
| US, no second factor | five wrong passwords, then the right one, unknown device | V `2026.10.1` | five `400` `invalid_grant`, then `200` |

Not run: the new-device steps of section 20.6 (the account was too new), and anything that
needs an account in the older key format.

## 21. Write contracts: ciphers and folders (Vaultwarden)

The contracts of a personal login cipher's create, update, trash, restore and purge, and of a
folder's create, rename and delete (#130). The writes of `v0.3.0` (#132, #133, #136 to #139) work
against this section and nothing else; section 17 is the seeder's list of what a fixture needs,
not a contract.

The target is Vaultwarden, personal logins, cipherstring type 2 (epic #43, D5 and D11).
bitwarden.com is not covered.

Two labels, on every statement that is not plain definition:

- **Observed**: seen on `vaultwarden/server:1.37.5` on 2026-12-21, by the probe of section 21.15,
  over plain HTTP, with no web vault.
- **Read**: taken from the sources at the pins of section 2 and not exercised. Where the reading
  and an observation disagreed, the observation is what is written and the difference is said.
  No observed answer contradicted the reading of `VW`; where the observation says more than the
  reading (the date forms of section 21.6) the observation is what is written.

A **cipher object** is one element of `ciphers` in `/sync` (section 9). A **write answer** is the
body of the `2xx` of a write.

### 21.1 The wire at a glance

One method and path per write, the one the `CL` pin sends. The cipher routes are those of the
SDK that `CL` calls for every cipher write; the folder routes are called by `CL` directly. The
server has other routes for the same writes (for example `POST /api/ciphers/<id>` for an update,
`POST /api/ciphers/<id>/delete` for a purge); they are not contracted.

| Write | Method and path | Body | Success answer |
| :-- | :-- | :-- | :-- |
| Cipher create | `POST /api/ciphers` | the cipher body (21.2) | `200`, a full cipher object (21.7) |
| Cipher update | `PUT /api/ciphers/<id>` | the cipher body with `lastKnownRevisionDate` | `200`, a full cipher object |
| Cipher trash | `PUT /api/ciphers/<id>/delete` | none | `200`, empty body |
| Cipher restore | `PUT /api/ciphers/<id>/restore` | none | `200`, a full cipher object |
| Cipher purge | `DELETE /api/ciphers/<id>` | none | `200`, empty body |
| Folder create | `POST /api/folders` | `{"name": <cipherstring>}` | `200`, `id`, `name`, `object`, `revisionDate` |
| Folder rename | `PUT /api/folders/<id>` | `{"name": <cipherstring>}` | `200`, the same four keys |
| Folder delete | `DELETE /api/folders/<id>` | none | `200`, empty body |

Every request carries `Authorization: Bearer <access_token>`; a body is JSON. An id in a path is
the UUID text the server gave; anything else in that place is `422` (observed). Trash, restore and
purge need no body: observed for trash and restore, a stray body, with a stale date in it, changed
nothing; read, purge takes none.

Sources: `CL:libs/common/src/vault/services/cipher-sdk.service.ts` (which write calls which SDK
function), `SDK:crates/bitwarden-vault/src/cipher/cipher_client/create.rs`, `edit.rs`,
`delete.rs` and `restore.rs` (the calls), `CL:libs/common/src/vault/services/folder/folder-api.service.ts`
and `CL:libs/common/src/vault/models/request/folder.request.ts` (the folder calls and their one-field
body), `VW:src/api/core/ciphers.rs` and `VW:src/api/core/folders.rs` (the routes). Read, for the
routes the pins send; observed, for each answer.

### 21.2 The cipher body

JSON, `camelCase`. A key that is not in the table is ignored by the server (observed with an
unknown top-level key). Required means that omitting it, or sending `null`, fails (observed).

| Key | Create | Update | Notes |
| :-- | :-- | :-- | :-- |
| `type` | required, `1` | required, `1` | Omitted or `null`: `422`. An update whose `type` is not the stored one reads the type data of the other type and fails with `400` "Data missing" (observed with `2` on a login) |
| `name` | required | required | A cipherstring; the server does not check that it is one. Omitted or `null`: `422` on `1.37.5`, `400` "The Name field is required." on `1.38.0` (21.17) |
| `encryptedFor` | required on `1.37.5`, optional on `1.38.0` | required on `1.37.5`, optional on `1.38.0` | The account's user id (21.10). Omitted or `null`: `422` on `1.37.5`; accepted on `1.38.0`, which refuses another account's id with `400` (21.17) |
| `login` | required | required | The login object (21.4). Omitted or `null`: `400` "Data missing" |
| `key` | optional | optional | The wrapped item key, or `null` (21.5) |
| `folderId` | optional | optional | A folder id, `null`, or the empty string (the last two mean no folder). An unknown id, or another account's: `400` "Invalid folder" |
| `notes` | optional | optional | A cipherstring or `null`. Longer than 10,000 characters: `400` |
| `fields` | optional | optional | The custom fields (21.4) |
| `passwordHistory` | optional | optional | The history entries (21.11) |
| `favorite` | optional | optional | A boolean |
| `reprompt` | optional | optional | `0` or `1`; any other number is stored as `0` |
| `archivedDate` | optional | optional | A date, or `null` |
| `organizationId` | optional | optional | `null` for a personal item; read: another value is refused |
| `lastKnownRevisionDate` | ignored | optional | Section 21.6 |
| `card`, `identity`, `secureNote`, `sshKey`, `bankAccount`, `driversLicense`, `passport` | ignored | ignored | The placeholders of the other types; observed: present as `null` or absent, no difference |
| `id`, `object`, `attachments`, `collectionIds`, `creationDate`, `deletedDate`, `edit`, `organizationUseTotp`, `permissions`, `viewPassword` | ignored | ignored | Server-computed. Observed (all but `attachments`): sending them back changes nothing; `id` in the body is not used, on create either (the server picks its own) |

Observed: a create whose `lastKnownRevisionDate` is `"garbage"` or the epoch is `200`. A create
with an unknown folder is `400`; one with another account's `encryptedFor` is `422`.

Read, not observed (attachments are out of scope): the body's `attachments` key is unused, and
an update does not touch an item's attachments unless the key-rotation key `attachments2` is sent.

Source: `VW:src/api/core/ciphers.rs` (`CipherData`, `post_ciphers`, `put_cipher`,
`update_cipher_from_data`).

### 21.3 What the official client sends

For `CL` and the SDK it calls, an edit builds the body from the decrypted cipher, so every key
of 21.2 is present on the wire, `lastKnownRevisionDate` included. That is the "replace the whole
cipher" shape, and it is the shape the next sections make safe.

Read: `lastKnownRevisionDate` is the revision date of the cipher the client holds, as RFC 3339 UTC
text with milliseconds (the SDK cuts the microseconds of the server's date to three digits);
`archivedDate` is sent in the same form; `encryptedFor` is the user id; `encryptedByKeyId` is the
id of the key the item was encrypted by, when the account has one.

Source: `SDK:crates/bitwarden-vault/src/cipher/cipher.rs` (the conversion to the request model),
`SDK:crates/bitwarden-vault/src/cipher/cipher_client/edit.rs`.

### 21.4 Building an update from a `/sync` cipher object

This table is normative: #132 and #138 implement it and decide nothing about the wire. Every key
of a cipher object of `1.37.5` has a row. Observed, for all rows together: an update built by the
table from a cipher object, with no edit, leaves that cipher equal in `/sync` to what it was,
except `revisionDate`. It was run on both KDF accounts, on a cipher with an item key and one with
`key: null`, and on a cipher carrying every optional part (custom fields of the four kinds, two
history entries, favorite, reprompt, a folder, an archived date, URIs with their match rule and a
checksum, and the extra login keys `passwordRevisionDate`, `autofillOnPageLoad` and
`fido2Credentials`).

| Key of the cipher object | In the update body | Why |
| :-- | :-- | :-- |
| `archivedDate` | as is | Absent or `null` unarchives the item (21.5) |
| `attachments` | dropped | Read: the server's attachment list; the body's key is unused |
| `bankAccount`, `card`, `driversLicense`, `identity`, `passport`, `secureNote`, `sshKey` | as is (`null`) | Placeholders; may be omitted with no effect |
| `collectionIds` | dropped | Computed from collection membership; none for a personal item |
| `creationDate` | dropped | An update never changes it |
| `deletedDate` | dropped | An update never changes it: an update of a trashed item leaves it trashed |
| `edit`, `viewPassword`, `permissions`, `organizationUseTotp` | dropped | Computed per request |
| `favorite` | as is | Absent or `null` leaves the flag alone; `true` or `false` sets it |
| `fields` | as is, every entry whole | Absent or `null` empties the list; an entry keeps `name`, `value`, `type` and `linkedId`, and an entry with no `type` becomes type `1` (hidden) |
| `folderId` | as is | Absent or `null` takes the item out of its folder |
| `id` | the path | Not used from the body |
| `key` | as is | Absent or `null` drops the item key (21.5). It is never rebuilt on an update |
| `login` | as is, minus `uri` (below) | The server stores the whole object as sent and replaces the stored one |
| `name` | as is | Required |
| `notes` | as is | Absent or `null` clears them |
| `object` | dropped | `"cipherDetails"`, never read back |
| `organizationId` | as is (`null`) | Must match the stored one |
| `passwordHistory` | as is, every entry whole | Absent or `null` empties it (21.11) |
| `reprompt` | as is | Absent or `null` resets it to `0` |
| `revisionDate` | renamed `lastKnownRevisionDate` | Section 21.6; the text is sent unchanged |
| `type` | as is | Required |
| (none) | added `encryptedFor` | The account's user id (21.10); required on update |

Inside `login`: `username`, `password`, `totp`, `uris`, and every other key the object carries
(`passwordRevisionDate`, `autofillOnPageLoad`, `fido2Credentials`, and any key a later client
adds) go back as is, because the object replaces the stored one (observed: leaving any one of
them out loses it). `uri` is dropped: the server computes it from the first entry of `uris`
(sending it back changes nothing, observed). Each entry of `uris` goes back whole (`uri`,
`match`, `uriChecksum`, and whatever else it carries).

A key of the cipher object that this table does not list is not sent; the server ignores an
unknown top-level key (observed).

Sources: `VW:src/api/core/ciphers.rs` (`update_cipher_from_data`), `VW:src/db/models/cipher.rs`
(`to_json`, which builds the answer and `/sync` alike).

### 21.5 What the server does with a field that is absent

The server replaces the whole stored cipher with the body, so an absent field is not "keep it".
Observed by omitting each key in turn, and sending `null` for each that can be `null`, then
reading `/sync`:

| Absent or `null` | Effect |
| :-- | :-- |
| `key` | The item key is dropped: `key` is `null` in `/sync` and the stored fields are untouched, so (reasoned) they are under a key the item no longer names. The one loss that cannot be told from outside |
| `notes` | Cleared |
| `folderId` | The item leaves its folder |
| `fields`, `passwordHistory` | Emptied |
| `reprompt` | `0` |
| `archivedDate` | Unarchived |
| `favorite` | Unchanged (only `true` and `false` change it) |
| `lastKnownRevisionDate` | No revision check (21.6) |
| `login` | `400` "Data missing" |
| `name`, `type`, `encryptedFor` | `422` |
| `card`, `identity`, `secureNote`, `sshKey` (on a login; section 24.4 for an SSH key item), `bankAccount`, `driversLicense`, `passport`, `organizationId` (personal item) | No effect |

Inside an entry or an object: an absent `login` key is lost (21.4); an absent `uris[].match` or
`uriChecksum` is lost with its entry; an absent `fields[].type` becomes `1`; an absent
`passwordHistory[].lastUsedDate` becomes `1970-01-01T00:00:00.000000Z`.

So "send the cached cipher object back with the edited fields replaced" preserves everything,
provided the body is built by the table of 21.4: the round trip is the proof. Exceptions: none
for the keys of `1.37.5`. A cipher that carries attachments is not covered (not observed).

### 21.6 The revision rule

The field of an update that carries the revision date of the client's copy is
`lastKnownRevisionDate`, and the value is the cipher's `revisionDate`, as `/sync` or a write
answer gave it. Only an update checks it.

The rule, observed on both KDF accounts:

- The server compares its stored `revisionDate` with the date sent, in whole seconds, dropping
  the fraction. It refuses when the stored date is **2 seconds or more** after the date sent.
  Observed: a date 1.999999 s older than the stored one is accepted, 2.000000 s older is refused,
  and so is every older one tested up to a year; a date in the future is accepted.
- So the window is **just under 2 seconds**: two writes of one item that the second client based
  on the same copy overwrite each other with no refusal when the first one landed less than 2 s
  after the date the second one holds. Observed: client A writes, client B writes from the older
  copy within the window, B's content stays. Outside the window B is refused, and the refusal
  changes nothing (`/sync` is the same before and after the refused request).
- The date that counts is the stored one, not the clock: a replay of an update is refused only if
  someone else wrote at least 2 s after the date the update carries (observed: replaying one
  body twice, 2.2 s apart, is `200` both times).
- Read, and observed to hold: the SDK sends the cached date cut to milliseconds, which is up to
  1 ms older than the stored one. It is inside the window: observed `200`.
- A date that does not parse is not checked: observed `200` for a stale value in these forms:
  no zone (`2026-12-21T19:49:41.639`), date only, `garbage`, the empty string, and `null`. A
  value that parses is checked: `Z`, with or without a fraction, `+00:00`, a space instead of
  `T`. The zone is read but not applied: `+02:00` is read as the same wall clock in UTC
  (observed: a stale wall clock with `+02:00` is refused, and a wall clock two hours ahead with
  `+02:00` is accepted). A value that is not a JSON string or `null` (an integer, an object) is
  `422`. The client therefore sends the date as the server gave it, `Z` and all.
- An absent field is not checked either (observed), so a client that omits it gets no conflict
  detection at all. This is what makes the field mandatory in 21.4.
- The write that moves the date: an update (always, even with no edit), a trash, a restore (even of
  an item that is not trashed). A trash or a restore `2` s or more after the cached date makes
  the cached date stale for the next update (observed). Trash answers nothing, so the new date
  is learned from a `/sync`; restore answers the full object, which carries it. Purge removes
  the item. Deleting a folder does not move the dates of its items (observed).
- No other write checks a revision date. Observed: trash, restore and purge read none; folder
  create, rename and delete have no revision check at all (a rename sent with a date of the year
  2000 is `200`); create ignores the field.

The stale refusal is `400` with the standard error body of 21.8. The message is "The client copy
of this cipher is out of date. Resync the client and try again."

Sources: `VW:src/api/core/ciphers.rs` (`update_cipher_from_data`: the text is parsed as a date
and time with the RFC 3339 pattern into a value that has no zone, which is why the zone is
ignored, and the stored date minus the sent one is compared with `num_seconds() > 1`),
`CL:libs/common/src/vault/services/cipher-sdk.service.ts`,
`SDK:crates/bitwarden-vault/src/cipher/cipher.rs`.

### 21.7 Answers and the `/sync` shape

D3 of the epic patches the cache from an answer only when it is the full object. Observed, with
a field-by-field comparison (every key and every nested value) of each answer with the same item
as `/sync` returned it right after:

| Write | Answer | Equal to `/sync` |
| :-- | :-- | :-- |
| Cipher create | the cipher object, all 30 keys of 21.4, `object` `"cipherDetails"` | Yes, no difference, for an item with a key and one without, on both accounts |
| Cipher update | the same | Yes, no difference |
| Cipher restore | the same | Yes, no difference |
| Cipher trash | empty body | Not an object |
| Cipher purge | empty body | Not an object |
| Folder create | `id`, `name`, `object` `"folder"`, `revisionDate` | Yes, no difference |
| Folder rename | the same four keys | Yes, no difference |
| Folder delete | empty body | Not an object |

`collectionIds` is `[]`, `attachments` is `null` for an item with none, and `passwordHistory` is
an array, in both the answer and `/sync`. Read: the answers and `/sync` come from the same
function with different inputs (`collectionIds`, attachments, favorite and folder are looked up
per request), so an item with attachments or in a collection is the case to check again if one
is ever in scope.

The answer to trash and purge is `200` with a zero-length body and no `Content-Type`; a client must
not parse it.

Sources: `VW:src/api/core/ciphers.rs`, `VW:src/db/models/cipher.rs` (`to_json`),
`VW:src/api/core/folders.rs`, `VW:src/db/models/folder.rs` (`to_json`).

### 21.8 Classifying the answers

As in sections 8.1 and 9.1, by status and structure, never by message text.

The server has two kinds of refusal. An **application error** is `400` (or `422`) with
`Content-Type: application/json` and one fixed body: `message`, `validationErrors` (an object with
the key `""` holding the message), `errorModel` (`message`, `object: "error"`), `error` and
`error_description` (both empty), `exceptionMessage`, `exceptionStackTrace` and
`innerExceptionMessage` (all `null`) and `object: "error"`. A **framework refusal** is `text/html`
(an HTML page): `401`, `422`, and `400` for a body that is not JSON.

| Answer | Result |
| :-- | :-- |
| `200` with the expected body (a cipher object with a string `id`; a folder object; or empty for trash, purge and folder delete) | success |
| `401`, HTML | unauthorized: refresh once, repeat the write once, then session expired (section 8). Read: the check runs before the handler, so no write was applied |
| `400`, JSON error, on a cipher update | rejected: not applied. The stale revision, "Cipher doesn't exist" (an item that is gone), "Cipher is not write accessible", "Invalid folder", "Data missing" and the notes limit all look the same; **only the message text tells them apart** |
| `400`, JSON error, on a trash, restore or purge | not found ("Cipher doesn't exist"), or the item is another account's ("Cipher can't be deleted by user", "can't be restored by user") |
| `400`, JSON error, on a folder write | "Invalid folder": gone, never existed, or another account's |
| `422`, JSON error, on a create | `1.37.5`: `encryptedFor` is not the signed-in account ("Invalid user cipher"). On `1.38.0` that is a `400` and a missing `name` is a `400` too (21.17) |
| `422`, HTML | the body is not what the server reads: a required key missing or null, a key of the wrong type, an id in the path that is not a UUID |
| `400`, HTML | the body is not JSON |
| `429` | rate limited. Read: no write route of the cipher and folder files calls the limiter (it guards sign-in, administration and unauthenticated routes), so none was seen; a proxy can send it |
| connection, DNS or timeout failure | unreachable (the write may have been applied, 21.9) |
| TLS or certificate failure | certificate not accepted (no request was sent) |
| a `2xx` whose body is not what the row above expects, anything else: 3xx, `5xx`, over 1 MiB | not understood (the write may have been applied, 21.9) |

**The discriminator of a stale update.** There is none beyond text: status `400`, content type
and body shape are the same for a stale update and for the item being gone. Message text is not
read (section 8.1), so #132 applies the fallback of D13: any `400` of an update, JSON error body,
is "rejected": the command syncs and fails, and the retry is the user's (#132, D4). Running the
update again is safe because a refusal changes nothing and an update built from a fresh `/sync`
carries the current date. Observed: the sequence stale, resync,
update is `400`, then `200`.

Sources: `VW:src/error.rs` (the JSON error and its status), `VW:src/api/core/ciphers.rs`,
`VW:src/api/core/folders.rs`, `VW:src/ratelimit.rs`. Observed for every row but `429`, `5xx` and
the transport rows.

### 21.9 After the request was sent

What a client can know when it sent a write and has no usable answer: a timeout, a dropped
connection, or a `2xx` whose body does not parse. Reasoned from the observations below, not seen
(no fault was injected):

- **The client cannot know whether the write was applied.** The server answers after it has
  committed, so a `2xx` means applied (read: the handler returns after the save), and no answer
  means unknown. The one source of truth is a `/sync`.
- **An unparseable `2xx` means applied**, with an answer the client cannot use. It must not
  repeat a create. After an update or a restore it must not patch the cache from the answer.
- **Repeating is safe or not, per write**, from the second send of each, observed:

| Write | Repeat | Observed |
| :-- | :-- | :-- |
| Create | **not safe** | Two creates of one body make two items with two ids; the server ignores a client-chosen `id`. There is no idempotency key |
| Update | safe | The same body twice is `200` twice and leaves the same content (the date it carries is compared with the stored one, 21.6, so it is refused only if someone else wrote 2 s or more after it) |
| Trash | safe | `200`, empty, again; the trash date and the revision date move (21.13) |
| Restore | safe | `200` and the full object, again, also for an item that is not trashed; the revision date moves |
| Purge | answers `400` once applied | The second is `400` "Cipher doesn't exist": the same as an item that was never there. The client treats a `/sync` without the item as done |
| Folder create | **not safe** | Two folders, two ids, same name |
| Folder rename | safe | `200` again |
| Folder delete | answers `400` once applied | The second is `400` "Invalid folder" |

- **A timeout after a create** leaves a possible duplicate. The server offers nothing to match on
  but content, so detection is for #136 to design; the wire gives nothing for it.

### 21.10 The account id for `encryptedFor`

`encryptedFor` is the signed-in account's user id, a UUID. On `1.37.5` it is required in the body
of a create and of an update (`422` without it); `1.38.0` makes it optional on both and compares
it whenever it is sent (21.17). Observed: its value is compared only on create
(another account's id is `422` "Invalid user cipher"); an update accepts any string, another
account's id and non-UUID text included. The client sends the real id on both.

The id comes from `profile.id` of `/sync` (section 9), where the cache can keep it. Observed: it
is the same text as the `sub` claim of the access token and as `id` of `GET /api/accounts/profile`;
only the first is contracted, because `tyr` does not decode its access token and the second is one
more request.

`encryptedByKeyId` is an optional key id. Read: only a create compares it, and only for an account
that has a key id; the probe's accounts could not exercise it, so it is not observed. The body
does not need it.

Sources: `VW:src/api/core/ciphers.rs` (`post_ciphers`), `VW:src/auth.rs` (the token claims).

### 21.11 Password history (D14)

Read only: no official client was run. At `CL` and `SDK`, an edit of a cipher compares the saved
password with the new one, as plain text, after decrypting both. Then:

- **Password changed** (the saved one is not empty and differs): one new entry whose `password` is
  the **old** password and whose `lastUsedDate` is the time of the change, in UTC, and the login's
  `passwordRevisionDate` is set to the same time.
- **Unchanged**: no entry, and `passwordRevisionDate` is kept.
- **Saved password empty, new one not**: no entry; `passwordRevisionDate` is set.
- The new entries go **in front of** the old ones (newest first) and the list is cut to **5**
  entries, dropping the oldest.
- A change to a hidden custom field (type `1`) adds an entry too, whose text is the field's name,
  a colon and a space, and the old value. Not contracted for `tyr` (it keeps only the password
  rule unless #138 says otherwise).
- An entry is `{"password": <cipherstring>, "lastUsedDate": <date>}`. The cipherstring is under the
  same key as the cipher's other fields: the item key, or the user key when `key` is `null`.

Observed: **the old password's cipherstring can be moved into the history unchanged, with no
decryption**. On both KDF accounts, an update that sets a new `login.password` (under the item
key), puts the old `login.password` string, byte for byte, as the first history entry, and sets
`login.passwordRevisionDate` was accepted; the entry then decrypted under the item key to the old
password, the new password decrypted under the item key, and the user key could not open the entry.
For a cipher with `key: null` an entry decrypts under the user key. The official client decrypts and
re-encrypts the old password (a new IV); the result differs only in the IV. There is nothing to
report to #132.

Observed about what the server does with the list: it stores what it is sent, with no cap
(seven entries were kept) and no reordering; an entry without a string `password` (`null`) is
dropped; `lastUsedDate` is read as RFC 3339 and rewritten as UTC with microseconds
(`…:18.123Z` and `…:18.123456789+00:00` are accepted), and a missing or unparseable one becomes
`1970-01-01T00:00:00.000000Z`. `passwordRevisionDate`, inside `login`, is rewritten the same way
and is otherwise not checked. So the cap and the order are the client's job.

Sources: `SDK:crates/bitwarden-vault/src/cipher/cipher.rs` (`update_password_history`),
`SDK:crates/bitwarden-vault/src/cipher/login.rs` (`detect_password_change`),
`SDK:crates/bitwarden-vault/src/password_history.rs` (the entry, the cap),
`SDK:crates/bitwarden-vault/src/cipher/cipher_client/edit.rs`, `VW:src/db/models/cipher.rs`
(`to_json`), `VW:src/util.rs` (`validate_and_format_date`).

### 21.12 Folders

- **Create**: `POST /api/folders`, `{"name": <cipherstring>}`, under the user key. A missing or
  `null` `name` is `422`. The server stores any string: observed `200` for the empty string, plain
  text and 1000 characters. The answer is the folder object (21.7).
- **Rename**: `PUT /api/folders/<id>`, the same body. The answer is the folder object with the same
  `id` and a new `revisionDate`. There is no revision check and no date in the body is read
  (observed). An id that is unknown, deleted, or another account's: `400` "Invalid folder".
- **Delete**: `DELETE /api/folders/<id>`, `200`, empty. Observed: the **items of a deleted folder
  are not deleted**: each stays in `/sync` with `folderId: null` and its `revisionDate` unchanged.
  So a cached item that was in the folder keeps a dangling `folderId` until the next sync, and an
  update that sends it is `400` "Invalid folder" (observed). A second delete, or a rename of a
  deleted folder, is `400`.
- **Names**: two folders may share a name, and even the same cipherstring (observed: both `200`,
  two ids). The server cannot see the names, so the check is the client's (the epic's decision).
- Another account's folder behaves as an unknown one for rename and delete (`400`, nothing changed).

Sources: `VW:src/api/core/folders.rs`, `VW:src/db/models/folder.rs`.

### 21.13 Trash, restore and purge (D8)

- **In `/sync`**: a trashed cipher stays in `ciphers` with the same set of keys, and `deletedDate`
  set (UTC, microseconds, `Z`). Everything else is as before; the revision date has moved. A
  purged cipher is gone.
- **Trash** (`PUT /api/ciphers/<id>/delete`): `200`, empty. It sets `deletedDate` and moves
  `revisionDate`. Trashing a trashed item is `200` and moves both dates again (observed 1.1 s
  later).
- **Update of a trashed item**: allowed, keeps it trashed (`deletedDate` is not touched; the answer
  shows it).
- **Restore** (`PUT /api/ciphers/<id>/restore`): `200` with the full object, `deletedDate` `null`
  and a new `revisionDate`. For an item that is not trashed it is `200` too, and the date moves.
- **Purge** (`DELETE /api/ciphers/<id>`): `200`, empty, for a trashed item and also for one that
  was never trashed (it is deleted outright, with no need to trash it first).
- **Gone item**: purge, trash, restore and update of an item that does not exist are all `400`
  "Cipher doesn't exist". Another account's item is `400` for each, and nothing changes.
- **Retention**: read only. The server setting `TRASH_AUTO_DELETE_DAYS` (a whole number of days) is
  unset by default and `0` is the same: no trashed item is deleted automatically. When it is set,
  a scheduled job (`TRASH_PURGE_SCHEDULE`, daily at 00:05 by default) deletes every cipher whose
  `deletedDate` is older than that many days, so the clock runs from `deletedDate`, which a second
  trash moves. The probe's container set none, and the job is scheduled, so it was not observed.

Sources: `VW:src/api/core/ciphers.rs`, `VW:src/db/models/cipher.rs` (`purge_trash`),
`VW:src/config.rs` (`trash_auto_delete_days`, `trash_purge_schedule`),
`SDK:crates/bitwarden-vault/src/cipher/cipher_client/delete.rs` and `restore.rs`.

### 21.14 Encryption rules for the component that encrypts

The agent holds the keys and encrypts, so these are obligations on it (decision D5). They extend
sections 10 to 12 to the encrypt direction.

1. **Type 2 only.** Never write another cipherstring type, and never replace a string by one of a
   weaker type.
2. **One string**: a fresh random 16-byte IV from the system's secure random source for every
   string encrypted, PKCS#7 padding, AES-256-CBC with the 32-byte encryption half of the key, then a
   MAC: HMAC-SHA256 with the 32-byte MAC half over the IV followed by the ciphertext
   (encrypt, then MAC). The text is `2.` and the standard base64 (with padding) of the IV, the
   ciphertext and the MAC, joined by `|`. An IV is never reused, and never derived from the plaintext.
3. **A string that is not edited is sent back byte for byte**, never decrypted and re-encrypted.
4. **A new item** gets a fresh random 64-byte item key, wrapped under the user key as a type 2
   string (64 bytes of plaintext make an 80-byte ciphertext), sent as `key`; every encrypted field
   of the item (`name`, `notes`, `login.username`, `login.password`, `login.totp`, each `uris[].uri`,
   every custom field's `name` and `value`, every history `password`) is encrypted under the item
   key, never under the user key.
5. **An edit** reuses the item's key arrangement: `key` is sent back unchanged, so it is not
   re-wrapped and not replaced; an edited field is encrypted under the item key (unwrapped with the
   user key); when `key` is `null`, under the user key, and `key` stays `null` (no upgrade). A body
   that drops `key` loses the item key (21.5).
6. **A folder name** is under the user key.
7. The server never checks any of this (observed: it accepts any string for any field), so the
   rules are the encryptor's alone, and a test is the only check.

Known answers for rule 2 and rule 4 are in `vectors.json` (section 13): the cases whose name has
`_encrypt_` in it. They are fixed key, fixed IV and plaintext with the exact cipherstring; the tests
run them in the decrypt direction, and #133 adds the encrypt direction.

Sources: `SDK:crates/bitwarden-crypto/src/enc_string/symmetric.rs` (section 11),
`CL:libs/common/src/vault/services/cipher.service.ts` (read: the key arrangement),
`SDK:crates/bitwarden-vault/src/cipher/cipher.rs` (read: the item key and the history under it).

### 21.15 How this section was observed

One Python probe, written for the spike, not committed and destroyed on 2026-12-21 with the
container it ran against. It started `vaultwarden/server:1.37.5` with signups open, no mail, the
sign-in rate limit relaxed and the data on a memory file system, on `127.0.0.1` over plain HTTP,
and made everything through the API, as the seeder does (sections 17.1 to 17.6): three accounts
(PBKDF2, Argon2id, and a third PBKDF2 account to be the "other account"), a folder, and login
ciphers with custom fields, password history, the favorite flag, reprompt, an archived date and
extra login keys, all with made-up values. Each write was sent at least twice.

It made 1,055 requests: 603 reads of `/sync` and one of the profile; 25 ciphers created; 344
updates sent (`200` 295, `400` 35, `422` 12, `401` 2); 9 trashes, 8 restores and 2 purges that
were applied; 22 folders created, 3 renamed and one deleted, plus the refusals of each; the rest
sign-up and sign-in. One omission run was repeated after a bug of the probe, and the counts
include the first. The list by method, path and status is in the pull request of #130. No token,
key, password or body content is in the repository, an issue or a pull request (`TM-LEAK-7`).

Not observed: a server error (`5xx`), a rate limit, a fault in the connection, an account with a
key id, an item with attachments or in a collection, the trash retention job, and any official
client (the history rule is read).

### 21.16 What the later issues need

- **#132 and #133 (create and update)**: the differences of 21.17 (a `400` for a missing `name`
  and for another account's `encryptedFor`, on `1.38.0`).
- **#132 (update)**: the table of 21.4 and the rule of 21.6; D13 for the stale answer (21.8); a
  trash makes the cached date stale and answers nothing (21.6, 21.13): sync before the next
  update; an edit within 2 s of another write is not refused (21.6).
- **#133 (encrypt)**: 21.14, and the vectors with `_encrypt_` in their names.
- **#136 (create)**: no idempotency (21.9); `key` is a fresh item key (21.14).
- **#137 (folders)**: 21.12; a folder delete leaves cached items with a dangling `folderId`.
- **#138 (password history)**: 21.11.
- **#139 (trash, restore, purge)**: 21.13, 21.9.

### 21.17 Where `1.38.0` answers differently (#149)

Observed on `vaultwarden/server:1.38.0` on 2026-12-21 by a second probe of #149 (a throwaway
container, one PBKDF2 account, made-up values, over plain HTTP), which repeated the rows of
sections 21.1 to 21.13 that a client depends on. Everything not listed below answered as
written above:

- Folder create, rename and delete, with the same four keys, the empty delete answer, "Invalid
  folder" (`400`) for a deleted folder, `422` for a missing `name`, and two folders of one name.
- A cipher create (`200`, the answer equal to the `/sync` object), an update with
  `lastKnownRevisionDate` (`200`; a date 2.2 s older than the stored one `400` JSON; an
  unparseable date skipped, `200`; an integer `422`), trash, restore and purge (`200`, empty or
  the object, a second trash `200`, a purge of a gone item `400`), an unknown folder `400`, a
  body that is not JSON `400`, an id in a path that is not a UUID `422`, an update that changes
  `type` `400`.

What differs, and what it means for the code:

| Request | `1.37.5` (sections above) | `1.38.0` |
| :-- | :-- | :-- |
| create or update with no `name`, or `null` | `422` | `400`, JSON error, "The Name field is required." |
| create or update with no `type` | `422` | `422`, JSON error (unchanged) |
| create or update with no `login` | `400` "Data missing" | `400` "Data missing" (unchanged) |
| create with no `encryptedFor` | `422` | `200` (#147) |
| update with no `encryptedFor` | `422` | `200` |
| create with another account's `encryptedFor` | `422` "Invalid user cipher" | `400` "Cipher was not encrypted for the current user. Please try again." |
| update with another account's `encryptedFor` | `200` (any string accepted) | `400`, the same message |

So the classification of 21.8 is by status and structure on both: a `400` JSON error on a create
or an update is "rejected", never text-read, and `tyr` always sends the real id, so none of the
`422` rows is reached by a client that follows 21.2. A client must not rely on the `422` of a
create for "another account's `encryptedFor`" (it is `400` on `1.38.0`). Not observed on
`1.38.0`: `429` on any write, attachments, and an organization item (as before).

Sources: `VW:src/api/core/ciphers.rs`. Observed for every row.

### 21.18 The URI checksum (#220)

Each entry of `login.uris` carries `uriChecksum` beside `uri` and `match`:

- **Value**: the standard base64, padded, of the SHA-256 of the URI's bytes, encrypted as a type 2
  cipherstring under the key that encrypts the URI. Known answer: `https://test.com` gives
  `OWk2vQvwYD1nhLZdA+ltrpBWbDa2JmHyjUEWxRZSS8w=`.
- **What the official clients do with it**: when they decrypt a cipher that has its own `key` (or
  an account of the newer security state), they drop every URI whose checksum is absent or does
  not match. A save from such a client then removes the dropped URIs from the server. A cipher with
  no item key keeps them. Before they encrypt a cipher they compute the checksum of every URI they
  still hold.
- **The server** stores and returns the value and reads nothing of it.

Observed on `vaultwarden/server:1.38.0` with `bw` 2026.11.2 on 2026-12-24: an item `tyr` 0.3.0
created with a URI and no checksum shows `uris: []` in `bw get item`, and after `bw edit item`
changes only the notes the URI is gone from `/sync`. An update of a cipher in the trash keeps
`deletedDate` and the attachments.

`tyr` sends a correct checksum with every URI it writes and adds the missing ones of an item it
updates (`cli-surface.md` section 3.19). It does not check the checksum of what it reads.

Sources: `SDK:crates/bitwarden-vault/src/cipher/login.rs` (`generate_checksum`,
`is_checksum_valid`), `SDK:crates/bitwarden-vault/src/cipher/cipher.rs` (when they are dropped,
and computed before encryption). Behaviour observed as above.

## 22. A cipher stored as one encrypted blob (Vaultwarden 1.38.0)

What `vaultwarden/server:1.38.0` stores and returns when a client sends a cipher whose content is
one sealed blob, and what `tyr` does with it (spike #148, found by #129, section 15.2 item 4).
`VW` moved to `1.38.0` in #149 (section 15.3); `1.37.5` was not tried with a blob.

Three labels, on every statement that is not plain definition:

- **Observed**: seen on `vaultwarden/server:1.38.0` on 2026-12-21, by the probe of section 22.8,
  over plain HTTP, with no web vault and no official client.
- **Read**: taken from the sources and not exercised. `VW1.38` is `VW` at tag `1.38.0`, commit
  `d9c15a57f626348db121e48341e2a4c6b56b5547`; `SDK` is at its pin (section 2). `CL` was not read.
- **Verified**: the cryptography of section 22.6, against the constants the `SDK` tests record
  (#152).

### 22.1 What it is

A cipher of the **blob format** keeps its sensitive content (name, notes, the per-type data, custom
fields, password history) sealed in a single string, `data`, instead of in one cipherstring per
field. Ciphers of the **legacy format** (every cipher of sections 9 and 21) keep per-field
cipherstrings. Both formats coexist in one vault, one `/sync` returns both (read: `SDK`
`cipher/README.md`, "Storage formats").

### 22.2 When the server stores one (read, observed)

- **Read**: the server stores a cipher as a blob when the request's `data` parses as a JSON object
  with a top-level key `format_version`. It checks nothing else: the contents of `format_version`,
  `wrapped_cek` and `envelope` are not looked at (`VW1.38:src/db/models/cipher.rs`
  `is_data_blob_encrypted`, `VW1.38:src/api/core/ciphers.rs` `CipherData::is_blob`,
  `set_cipher_content`).
- **Observed**: it accepted a blob with a `format_version` of `1` on an account that was not a V2
  account (registered with the flat body and `keys` of section 22.8), a `key` of `null`, and
  made-up contents. There is no account, feature-flag or client check.
- **Read**: which clients send one. The `SDK` writes a blob only for a cipher with no
  `organizationId`, from an account whose security state version is 2 or more
  (`SDK:crates/bitwarden-vault/src/cipher/cipher_client/mod.rs` `should_use_blob_encryption`,
  `SDK:crates/bitwarden-core/src/key_management/security_state.rs` `BLOB_SECURITY_VERSION`); that
  is the "V2" account of section 20.11. Organization ciphers are not written as blobs yet
  (the source names a ticket). The `SDK` README says its encrypt entry points still use the legacy
  path at the pin, so a blob is written by a client that has the blob path on.
- **Read**: `tyr` writes none (sections 21 and 22.7).

### 22.3 The wire shape

**Observed.** One personal login created with `data` (and no `name`, no `login`), read back by
`GET /api/ciphers/<id>` and in `/sync` (a cipher object, section 9):

| Key | Legacy cipher | Blob cipher |
| :-- | :-- | :-- |
| `data` | absent | a JSON **string**, byte for byte what was sent |
| `name` | a type 2 cipherstring | `null` |
| `notes`, `fields`, `passwordHistory` | as sent | `null` |
| the type object (`login`) | an object | `null` |
| `key` | the item key or `null` | what was sent (`null` in the probe) |
| `type`, `id`, `folderId`, `organizationId`, `deletedDate`, `revisionDate` and the others | as in section 9 | the same keys, the same meaning |

A blob cipher has every key of a legacy one plus `data`; no key is missing. The placeholder
objects for the other cipher types are `null` as before.

**Read** (`VW1.38:src/db/models/cipher.rs` `to_json_scoped`): `data` is set and `name` forced to
`null` when the stored `data` is a blob; for every other cipher the answer has no `data` key at
all. The server's stored `name` column of a blob cipher is empty, which is never sent.

The string in `data` is itself JSON, with these keys (read, `SDK` `cipher/blob/sealed.rs`;
observed: the probe's own string came back unchanged, so the server does not interpret them):

| Key | Content |
| :-- | :-- |
| `format_version` | the number `1`; any other value is an unsupported blob to the `SDK` |
| `wrapped_cek` | a cipherstring: the content-encryption key, wrapped (section 22.6) |
| `envelope` | standard base64 of a COSE_Encrypt0 message (section 22.6) |

**Read**: a request is limited to a `data` of `MAX_CIPHER_DATA_LENGTH` characters
(`VW1.38:src/api/core/ciphers.rs` `validate_content`).

### 22.4 Detection

A cipher is a blob cipher when its `data` is a JSON string whose top-level object has the key
`format_version`. This is the rule of the server (`is_data_blob_encrypted`) and of the `SDK`
(`try_parse_blob`, which also needs `wrapped_cek` and `envelope` to read). It replaces the
provisional rule "`name` is `null` and `data` is not `null`" of #131: both agree on every cipher
seen, but a damaged legacy cipher with a `null` name is not a blob.

For `tyr` the check is made on the raw cipher object, after the skip rules of section 9.1
(type 1, no organization, not trashed). A blob cipher is therefore **not** a damaged entry. A
`data` that is not a string, or a string that is not JSON, or an object without `format_version`,
is not a blob: the cipher is read by the legacy rules and, with its `name` missing, is dropped and
counted (section 9.1).

### 22.5 Writes on a blob cipher (observed)

All on a personal login, with `lastKnownRevisionDate` as in section 21.6:

| Request | Answer | Effect on the stored cipher |
| :-- | :-- | :-- |
| `POST /api/ciphers`, `data` a blob, no `name`, no `login` | `200` with the object of 22.3 | stored as a blob |
| the same with a `name` and a `login` as well | `200`, the same | `name` and `login` ignored: the answer has `name` and `login` `null` |
| `POST`, `data` without `format_version`, no `name` | `400` "The Name field is required." | nothing |
| `POST`, `data` a blob, `type` 9 | `400` "Invalid type" | nothing |
| `PUT /api/ciphers/<id>` with the blob again and a new `folderId` | `200`, blob object | the blob is kept, the folder moves |
| `PUT /api/ciphers/<id>` with a `name` and a `login` and **no `data`** (the legacy body of section 21.2) | `200`, a legacy object | **the blob is gone**: the cipher is now a legacy cipher, its `data` key disappears, and what the blob held is lost |
| `PUT /api/ciphers/<id>/partial` (folder, favorite) | `200`, blob object | the blob is kept |
| `PUT /api/ciphers/<id>/delete`, then `/restore` | `200` (empty), then `200` blob object | the blob is kept, `deletedDate` set then cleared |
| `DELETE /api/ciphers/<id>` | `200`, empty | deleted |

So a legacy update is **not refused** by the server and destroys a blob. This is the one
dangerous finding: the server does not guard it, so `tyr` must.

**Read**: `VW1.38:src/api/core/ciphers.rs` `set_cipher_content` replaces the stored `data`, name,
notes, fields and history with the legacy ones when the request has no blob, and with the blob and
empty legacy columns when it has one.

### 22.6 What is inside a blob (verified against the SDK's recorded constants)

Taken from `SDK` at its pin (`crates/bitwarden-vault/src/cipher/blob/`,
`crates/bitwarden-crypto/src/safe/`, `.../cose/`, `.../keys/`, `.../store/context.rs`) and written
here in our own words. Verified on 2026-12-22 (#152): a script written from this section alone
opened the constants the `SDK` tests record at the pin `b865d1d` (the AES-256-GCM key and
envelope, the sealed blob with its wrapping key, and a login envelope with its key). The last two
use the `SDK`'s older XChaCha20-Poly1305 content-encryption key, so they prove every layer but
the AES-256-GCM one, which the first proves. No constant is copied into this repository. Not
observed: a blob written by an official client.

**Who can reach this.** The `SDK` writes blobs only for an account whose security state version is
2 or more, which is a V2 account (section 20.11), and `tyr` cannot unlock a V2 account. So **no
official client writes a blob on an account `tyr` can unlock today**; the reader becomes
reachable for real users with #121. The server stores one on any account (section 22.2).

**Key layers.**

1. The **wrapping key** is the item key (`key`, section 10.5) when the cipher has one, else the
   user key. A blob the `SDK` writes always has an item key (it generates one when missing), a
   64-byte AES-256-CBC-HMAC key, so on every account the item key's own wrap under the user key is
   the only layer that differs: type 2 on an account in the older format, type 7 on a V2 account
   (not read by `tyr`, #121).
2. `wrapped_cek` is a type 2 cipherstring under the wrapping key. Its plaintext is the
   content-encryption key (CEK) as a CBOR COSE_Key (RFC 9052 section 7), padded to at least 65
   bytes (the padding rule below), so it is longer than the 64 bytes of a legacy key.
3. The COSE_Key is a map: `1` (key type) `4` (symmetric), `2` (key id, 16 bytes), `3` (algorithm)
   `3` (A256GCM), `4` (key operations, an array of 3 to 6: encrypt, decrypt, wrap, unwrap; a
   sealed blob keeps decrypt only), `-1` (the 32 key bytes).
4. `envelope` is a COSE_Encrypt0 message (RFC 9052 section 5.2), untagged, a three-element array
   `[protected, unprotected, ciphertext]`:
   - `protected` is a byte string holding a map: `1` (algorithm) `3`; `3` (content type) the text
     `application/x.bitwarden.cbor-padded`; `4` (key id) equal to the CEK's; `-80002` (object
     namespace) `2`, "data envelope"; `-80001` (content namespace) `1`, "vault item".
   - `unprotected` is a map with `5` (IV), the 12-byte AES-GCM nonce.
   - `ciphertext` is a byte string, the AES-256-GCM ciphertext with its 16-byte tag appended.
   - The associated data is the CBOR encoding of the `Enc_structure` `["Encrypt0", protected, h'']`
     with `protected` the byte string exactly as received (RFC 9052 section 5.3).
5. **Checks before decrypting** (the `SDK` reader): the protected key id equals the CEK's; a
   namespace that is present must have the value above (a missing one is accepted, which the `SDK`
   does for both namespaces); the content type is the one above; the protected algorithm equals
   the CEK's. The `SDK` also opens XAES-256-GCM and XChaCha20-Poly1305 CEKs; `tyr` opens
   AES-256-GCM only and treats any other as "could not be decrypted".

**Padding.** The plaintext of the CEK and of the envelope is padded as follows: the bytes, then at
least one padding byte, each holding the number of padding bytes (at most 255), so that the total
is at least the minimum (65 for the CEK, 64 for the content). Reading removes as many bytes as the
last byte says; zero, or more than the length, is invalid. The minimum is the writer's rule; the
`SDK` reader does not check it, and neither does `tyr`.

**Content.** The unpadded envelope plaintext is CBOR: `{"version": "1", "content": {...}}`. The
content of version 1 has camel-case text keys: `name` (text), `notes` (text or null), `typeData` (a
map whose `type` is `login`, `card`, `identity`, `secureNote`, `sshKey`, `bankAccount`,
`passport` or `driversLicense` and which holds that type's fields), and `fields` and
`passwordHistory` (absent when empty). For `login`: `username`, `password`,
`passwordRevisionDate`, `uris` (absent when empty; each `uri` text or null, `match` null or the
number of section 19.1), `totp`, `autofillOnPageLoad`, `fido2Credentials`. **Every string is plain
text**: no cipherstring is nested in a blob. The `SDK` writes definite lengths, no tags and no
floats (dates are text).

The attachments and `localData` of a cipher are not in the blob (read).

### 22.7 What `tyr` does

Decided with the maintainer on 2026-12-21 (#148), for `v0.3.0`:

- **Reader and version 3 cache (#131, #134, #152)**: a blob cipher is kept exactly as the server
  sent it like every cipher. A **readable** one (#152) is in the read view like any login
  (untrashed or trashed) and counts as an item: `format_version` is the number `1`, `wrapped_cek`
  parses as a type 2 cipherstring, `envelope` is a non-empty standard base64 string, and `key` is
  `null` or a type 2 cipherstring. Any other blob (another format version, a `key` of another type,
  a broken container) is left out, counted apart from damaged entries, and reported by
  `vault sync` with its own warning (the count only). A readable blob that then fails to open
  (wrong key, bad tag, bad header, bad CBOR, content `version` other than `"1"`, a `typeData.type`
  other than `login`, or from `v0.6.0` `sshKey`, section 24.3)
  is left out at read time as a legacy item whose name cannot be decrypted is.
  The detection rule is section 22.4. `v0.2.x` and earlier readers see a blob cipher as a dropped
  entry (a `null` name, section 9.1), counted as damaged (read, not run).
- **Writes (#132)**: a blob cipher is never rewritten by `tyr`. Update, move and anything else
  that sends a body to `PUT /api/ciphers/<id>` are refused before any request, with a clear error,
  because the server would turn it into a legacy cipher and lose its content (section 22.5). A
  cipher that `tyr` cannot read is, for writes, the same as one in an unknown format. The
  requests that carry no cipher body (trash, restore, purge, sections 21.13) leave the blob intact
  and may be allowed for a blob cipher, but #132 owns whether they are offered for an item the user
  cannot see in a list. Creates keep the legacy field shape (section 21.2): observed, a legacy
  create (the body of section 17.5, `key` `null`) is `200` on `1.38.0` for the same account that
  stored the blobs, and it is read that the server needs nothing else (`validate_content` asks a
  `name` unless `data` is a blob).
- **Reading blob ciphers** (#152): the agent opens the layers of section 22.6 and returns the
  content the client asked for (`ipc-contract.md` sections 6.12 to 6.15). The user key of a V2
  account and type 7 cipherstrings are #121.

### 22.8 How this section was observed

One Python probe, written for the spike, not committed and destroyed on 2026-12-21 with its
container. It ran `vaultwarden/server:1.38.0` with signups open, no mail, the sign-in rate limit
relaxed and the data on a memory file system, on `127.0.0.1`, and made everything through the API
with made-up values: one account (PBKDF2), one folder, about ten ciphers.

Two facts about reaching it, which explain the failures of section 15.2 items 1 and 2:

- **Registration** (item 2, now isolated): the flat body of section 17.1 is refused with `400` "PublicKey
  and WrappedPrivateKey not found in RequestModel". The same body with
  `keys: {publicKey, encryptedPrivateKey}` is `200`: `publicKey` the standard base64 of an RSA
  public key in SPKI DER, `encryptedPrivateKey` a type 2 cipherstring (under the user key) of the
  PKCS#8 DER private key (a real 2048-bit pair was sent; whether the server checks them was not
  tried). The flat shape needs no other change. So the seeder (#147) needs a key pair, and
  section 17.1's "keys are optional" holds on `1.37.5` only.
- **Sign-in** (item 1): a password grant with `Bitwarden-Client-Name: cli` and
  `Bitwarden-Client-Version: 2026.11.0` is `200`, and `/sync` then answers as in section 9, with
  the extra `accountKeys` in `profile`.

The blob that the probe sent was built by a script from the reading of section 22.6 (an AES-GCM
COSE_Encrypt0 over padded CBOR, a `wrapped_cek` of type 2 under a random key) so that its
structure is realistic; the server does not open it, and no claim about the `SDK` rests on it.

Later, the acceptance run (#177) has `1.38.0` store one blob per account built by the seeder
(section 17.6), which `tyr` reads after a sync (observed, 2026-12-22).

Not observed: a V2 account, a blob written by an official client, an organization blob, a blob in
a collection, and any error other than the `400` rows of section 22.5.

### 22.9 What the later issues need

- **#131 and #134 (cache)**: 22.4 for the rule, 22.7 for what is kept and shown; the cipher
  object has one more key (`data`) than section 9 lists, which the "kept exactly as sent" cache
  preserves. A tolerated shape: `login: null` is the normal blob case, so the "damaged" count must
  not include it.
- **#132 (update)**: refuse a body-sending write to a blob cipher (22.5, 22.7); the table of
  section 21.4 must not be run on a blob cipher object, whose `name` is `null`.
- **#121 (V2 accounts)**: the item key's wrap under a V2 user key (type 7); the layers of 22.6
  below it are the same.
- **#146 and #147**: the causes of 22.8.

Sources: `VW1.38:src/api/core/ciphers.rs`, `VW1.38:src/db/models/cipher.rs`,
`VW1.38:src/api/core/accounts.rs` (registration keys),
`SDK:crates/bitwarden-vault/src/cipher/blob/{mod,sealed,encryption,v1}.rs`,
`SDK:crates/bitwarden-vault/src/cipher/cipher_client/mod.rs`,
`SDK:crates/bitwarden-core/src/key_management/security_state.rs`,
`SDK:crates/bitwarden-crypto/src/safe/data_envelope.rs`,
`SDK:crates/bitwarden-crypto/src/cose/mod.rs`,
`SDK:crates/bitwarden-crypto/src/cose/symmetric.rs`,
`SDK:crates/bitwarden-crypto/src/safe/helpers.rs`,
`SDK:crates/bitwarden-crypto/src/keys/symmetric_crypto_key.rs`,
`SDK:crates/bitwarden-crypto/src/keys/utils.rs`,
`SDK:crates/bitwarden-crypto/src/store/context.rs`.

## 23. Notification channel (Vaultwarden)

How a client of the pinned Vaultwarden learns that the vault changed without polling: the result of
the spike #190, for the story #198. The channel is optional: a client that cannot use it keeps its
periodic sync (#44, D11). A notification only schedules one ordinary `/sync` (section 9); nothing is
fetched or patched per object (D6).

In this section "observed" means observed on 2026-12-23 on `vaultwarden/server:1.38.0` over
loopback, directly or through a local nginx, with synthetic accounts (the method is section 23.13).
"Read" means read in the sources at the pins of section 2 and not exercised. `SDK` at its pin has
no client of this channel (only push-registration models), so nothing here cites it. bitwarden.com
was not looked at.

### 23.1 The connection

- **URL**: the server's base URL followed by `/notifications/hub`, as a WebSocket: `wss` for an
  `https` base and `ws` for an `http` base, which `TM-NET-2` allows on loopback only (both
  observed). A base with a path keeps it: the server mounts the hub under its base path (read), and
  the official client appends `/notifications` to the configured base URL (read).
- **Request**: an ordinary HTTP/1.1 upgrade (RFC 6455, version 13). No subprotocol, extension or
  further header is needed (observed). There is no negotiate step: `POST
  /notifications/hub/negotiate` is `404` (observed), and the official client skips negotiation
  (read).
- **Access token**: `Authorization: Bearer <access token>` on the upgrade, or the query parameter
  `access_token` (both observed). When both are present the query wins: a bad query value with a
  good header is `401` (observed). The official client, a browser, uses the query (read). **`tyr`
  sends the header only**: a reverse proxy logs the request line, token included (observed in the
  nginx access log).

| Upgrade request | Answer (observed) |
| :-- | :-- |
| a valid access token | `101` |
| no token | `401`, JSON body |
| empty, malformed or wrongly signed token; a token of another server; a refresh token | `401`, JSON body |
| an expired token | `401`, JSON body (section 23.5) |
| a token revoked by a new security stamp, not yet expired | **`101`** |
| any token, channel disabled (`ENABLE_WEBSOCKET=false`) | `404`, HTML body |

The hub checks the token's signature, issuer and lifetime and nothing else (read). A revoked
session therefore keeps a connection, and receives notifications, until the client ends it
(observed: after `security-stamp`, `/api/sync` answered `401` for the old token while the hub
still accepted it and still delivered). The connection is not evidence of a live session.

Sources: `VW:src/api/notifications.rs` (`websockets_hub`), `VW:src/auth.rs` (`decode_login`,
`WsAccessTokenHeader`), `VW:src/main.rs`, `VW:src/config.rs`,
`CL:libs/common/src/platform/server-notifications/internal/signalr-connection.service.ts`,
`CL:libs/common/src/platform/services/default-environment.service.ts`.

### 23.2 Handshake, framing, keep-alive and close

The protocol is the SignalR hub protocol in its MessagePack form, without negotiation.

1. **Handshake request**: after `101` the client sends one text message holding the JSON object
   `{"protocol":"messagepack","version":1}` followed by the record separator byte `0x1e`.
2. **Handshake response**: one binary message of three bytes, `{}` and `0x1e` (observed). The
   server answers a repeated request again, accepts one without the separator, and gives **no
   answer at all** to a different protocol, keeping the connection open (all observed; a different
   version is treated the same, read).
3. **Notifications**: binary messages. Each holds one or more SignalR messages, each preceded by
   its length as a base-128 integer, low group first, high bit set on all but the last byte. One
   SignalR message per WebSocket message was observed; a client reads any number.

The server does not wait for the handshake: a change made between `101` and the handshake request
was delivered before the handshake response (observed).

A notification is a MessagePack array:

| Index | Content |
| :-- | :-- |
| 0 | `1`, the SignalR "invocation" message type |
| 1 | an empty map (headers) |
| 2 | nil (no invocation id) |
| 3 | the string `ReceiveMessage` |
| 4 | an array of one map with the keys `ContextId`, `Type` and `Payload` |

`ContextId` is a string or nil, `Type` an integer (section 23.3) and `Payload` a map. Dates in a
payload are the MessagePack timestamp extension (type `-1`). No answer is expected or sent.

**Keep-alive.** The server sends a WebSocket ping frame at once and then every 15 seconds
(observed). Its payload is the three bytes `02 91 06`, a framed SignalR ping, but it arrives as a
control frame, not as a data message. The client answers with a pong carrying the same payload.
The server closes a connection from which it has received nothing for 30 seconds, checking every
15 (observed: a silent client was closed after 30 seconds; after a silent network drop, within 45
seconds). Any frame from the client counts (read). A client ping is answered with a pong, and a
binary SignalR ping is echoed (observed). After the handshake request `tyr` sends nothing but
pongs and a close frame.

**Client deadline.** `tyr` treats a connection on which no frame has arrived for 45 seconds (three
server pings) as dropped, and gives the handshake response 30 seconds. Without a deadline a silent
drop is never noticed: the client saw no error for 90 seconds while the server had already closed
its side (observed).

**Close.** A client close frame with status `1000` is answered with the same and the connection
ends (observed). The server sends no close frame of its own: on a missed keep-alive, a restart or a
kill the client sees the TCP connection end (observed). The server also drops a connection whose
writes block for 30 seconds or that has 100 updates queued (read).

Sources: `VW:src/api/notifications.rs` (`serve_ws_connection`, `serialize`, `create_update`,
`queue_update`).

### 23.3 Notification types

The server announces a change to every connection of the user, the writer's own included
(observed). Another user's connection received nothing (observed). `UserId` is in every payload
below.

| Type | Name | Sent on (pinned server) | Payload besides `UserId` | `ContextId` | `tyr` |
| :-- | :-- | :-- | :-- | :-- | :-- |
| 0 | cipher update | update, trash, restore, archive, unarchive of one item (observed) | `Id`, `OrganizationId`, `CollectionIds`, `RevisionDate` | writer | sync |
| 1 | cipher create | create (observed) | as type 0 | writer | sync |
| 2 | login delete | permanent delete of one item (observed) | as type 0 | writer | sync |
| 3 | folder delete | folder delete, also of a folder that holds items (observed) | `Id`, `RevisionDate` | writer | sync |
| 4 | ciphers | bulk trash, restore, move, archive, unarchive and delete (observed) | `Date` | nil | sync |
| 5 | vault | import, purge of the vault (observed) | `Date` | nil | sync |
| 6 | organization keys | organization membership changes (read) | `Date` | nil | ignore |
| 7 | folder create | folder create (observed) | `Id`, `RevisionDate` | writer | sync |
| 8 | folder update | folder rename (observed) | `Id`, `RevisionDate` | writer | sync |
| 9 | cipher delete | never sent by this server (read); the official client treats it as type 2 (read) | as type 0 | | sync |
| 10 | settings | equivalent-domain settings, KDF change (observed) | `Date` | nil | sync |
| 11 | logout | security stamp, password change, KDF change, key rotation, account or administrator actions that end sessions (the first three observed) | `Date`, sometimes `Reason` | writer or nil | session |
| 12, 13, 14 | send create, update, delete | sends (read) | `Id`, `RevisionDate` | | ignore |
| 15, 16 | authentication request, response | device approval (15 observed, 16 read) | `Id` | writer | ignore |
| 17 to 29, 100 | | not sent by this server; `100` is its "none" (read) | | | ignore |

One trash, restore, permanent delete, create or update of one item sends one message. A bulk
request and an import send **one** message of type 4 or 5 whatever their size (observed).

**Changes that are not announced** (observed): the partial update of one item (its folder and its
favourite flag, `PUT /api/ciphers/<id>/partial`) and a change of the profile name. The first is a
vault change that only the periodic sync or the next notification finds, so a client of this
channel still needs its timer and syncs after every (re)connect.

**Logout, type 11.** `Reason` is absent for a plain logout, `0` for a KDF change and `1` for a key
rotation. After a new security stamp the other device's `/api/sync` was `401` and its refresh `400`
(observed), so one ordinary sync discovers the ended session by section 8. After a KDF change on
this server the other device's access and refresh tokens **still worked** (observed). `tyr` does
not read `Reason`: type 11 only schedules a sync, and the session ends when that sync's token
refresh is rejected ([cli-surface.md](cli-surface.md) section 9.4).

**The official client** (read) applies types 0 to 3, 7 and 8 to one cached object, runs a full
sync on 4, 5 and 10, a forced sync and a reconnect on 6, keeps the session on a logout with reason
`0`, syncs on reason `1`, and logs out otherwise. It drops a message whose `ContextId` is its own
device identifier, or whose `UserId` is another account. It ignores types it does not know.

Sources: `VW:src/api/notifications.rs` (`UpdateType`, `send_*`, `LogOutReason`),
`VW:src/api/core/ciphers.rs` (`put_cipher_partial` and the write handlers),
`VW:src/api/core/folders.rs`, `VW:src/api/core/accounts.rs`, `VW:src/api/core/mod.rs`
(`post_settings_domains`), `CL:libs/common/src/enums/notification-type.enum.ts`,
`CL:libs/common/src/enums/push-notification-logout-reason.enum.ts`,
`CL:libs/common/src/models/response/notification.response.ts`,
`CL:libs/common/src/platform/server-notifications/internal/default-server-notifications.service.ts`.

### 23.4 A client's own writes

A client does receive the notifications of its own writes (observed). `ContextId` is the device
identifier (section 4) of the session that made the request, for types 0 to 3, 7, 8, 15 and a
logout by password change (observed). A client can therefore tell its own write by comparing
`ContextId` with the device identifier it signs in with. It cannot for types 4, 5 and 10, or for
a logout with a nil `ContextId`: `ContextId` is nil there (observed).

So the agent can recognise its own write of one item or folder, and not a bulk one.
The story #198 decided to skip it: a sync type whose `ContextId` is the account's device identifier
schedules nothing, and a write whose result the cache may not show asks for a sync itself
([cli-surface.md](cli-surface.md) section 9.4). Type 11 is never skipped. Skipping only ever drops
a sync, which the server could also do by sending nothing (`TM-NET-8`).

### 23.5 Token expiry while connected

An open connection **outlives its access token** and needs no refresh (observed). One connection
was held from its upgrade until 11 minutes after the token's expiry, 2 hours and 11 minutes in all
(the token lives 2 hours, section 6):

| After expiry | Observed, 2 and again 10 minutes after |
| :-- | :-- |
| the open connection | still open, pinged every 15 seconds, and delivered the notification of a change made by a second device |
| `GET /api/sync` with the expired token | `401` |
| a new upgrade with the expired token | `401`, JSON body |

The server sent nothing to announce the expiry and did not close. It checks the token at the upgrade
only (23.1, read). Longer than 11 minutes past expiry was not tried.

So `tyr` does not refresh a token for a connection that is open. The sync that a notification
schedules refreshes it on its `401` (section 8), and every new connection needs a token that is
still valid. As with a revoked token (23.1), an open connection is no evidence of a live session.

### 23.6 Delivery, latency and bursts (observed)

- On loopback a change made by a second client usually arrived 2 to 5 milliseconds after that
  client sent its request; a purge, a bulk archive and requests that hash a password took up to 200
  milliseconds.
- 50 sequential creates gave 50 messages in order within 170 milliseconds; 20 concurrent creates
  gave 20 within 30 milliseconds. The server coalesces nothing.
- The largest message seen was 226 bytes.
- **Nothing is replayed.** A client that reconnects gets nothing it missed. It must sync after each
  connection; the official client does (read).

### 23.7 Failure and absence

| Case | What the client sees |
| :-- | :-- |
| channel disabled on the server | `404` on the upgrade; sign-in, writes and `/sync` unaffected (observed) |
| reverse proxy that does not forward `Upgrade` and `Connection` | `404`, the same as disabled (observed) |
| proxy that refuses the path | its own status, `403` here (observed) |
| proxy that passes the upgrade | works, TLS included (observed) |
| proxy whose idle read timeout is below 15 seconds | `101`, then the connection ends (observed with 10 seconds; nginx's default of 60 is above the ping) |
| server restart or kill | the connection ends with no close frame; connecting while it is down is refused; the same token connects again afterwards, with no replay (observed) |
| silent network drop | nothing at all: no data, no error; the client's deadline (23.2) is the only signal (observed) |

The official client (read) waits a random 2 to 5 minutes after a failed start or a closed
connection before it tries again, asks for the current access token at each start, runs a full sync
on each successful connection, stays connected while the account is locked or unlocked, and
disconnects when it is signed out or marked inactive. The sync on connection is skipped when the
revision date of 23.11 is not newer than its last sync. It refuses a notifications URL that is not
`https`, outside development builds.

### 23.8 Client handling

As in sections 8.1 and 9.1, by status and structure, never by message text. The backoff, the
debounce and the minimum gap are those of [cli-surface.md](cli-surface.md) section 9.4, and what
`tyr vault status` shows for a state is in [ipc-contract.md](ipc-contract.md).

| State | When | Result |
| :-- | :-- | :-- |
| connected | `101` with a correct `Sec-WebSocket-Accept`, then the handshake response | sync once, then act on notifications |
| unauthorized | `401` on the upgrade | refresh once (section 8), try once more, then treat as not available; a refused refresh ends the session |
| not available | any other status (`3xx`, `403`, `404`, `429`, `5xx`, `200`); connection, DNS, TLS or certificate failure; a wrong or missing upgrade header; no handshake response in 30 seconds | keep the timer, retry with backoff; no command fails |
| dropped | the TCP or TLS connection ends, a close frame, a write error, or no frame for 45 seconds | retry with backoff, and sync after reconnecting |
| not understood: **closes** | invalid WebSocket framing (a masked server frame, a reserved bit or opcode, invalid UTF-8 in a text frame), a length prefix that does not fit its message, anything over a limit of 23.9 | close, then as dropped |
| not understood: **ignored** | a text message; a well-framed SignalR message that is not valid MessagePack, not an array, not type `1`, not for `ReceiveMessage`, without an integer `Type`, or with a `Type` that is not "sync" or "session" in 23.3 | drop the message, keep the connection; the periodic sync covers a missed change |

No redirect is followed (`TM-NET-5`), proxy variables are ignored, and the trust roots and the CA
file are those of section 8.1.

### 23.9 Limits a client imposes

- A WebSocket frame and a whole (reassembled) message are at most **64 KiB** each, nearly 300
  times the largest observed; the upgrade response headers are bounded too.
- The MessagePack reader bounds its nesting depth (8 is enough: the deepest observed value is
  four), and allocates nothing from a declared length.
- Time (`TM-NET-7`): 30 seconds to connect and receive the upgrade answer, 30 seconds for the
  handshake response, and after it a complete frame at least every 45 seconds.
- Of a payload nothing is trusted or used: only `Type`, and `ContextId` for the comparison of
  23.4. No field selects, fetches or changes an object (D6), and a notification can do no more than
  schedule a sync, which the minimum gap rate-limits (`TM-NET-8`). Nothing of a payload and no
  token is logged.

### 23.10 The stop rule (#44, D11)

| Test | Result | Evidence |
| :-- | :-- | :-- |
| 1. The channel works against the pinned Vaultwarden over TLS with `rustls` and `aws-lc-rs` only, with an extra CA file, and over `http://` on loopback | **pass** | A probe with `rustls` 0.23.49 (`aws-lc-rs`) and `tungstenite` 0.30.0 got `101`, the handshake response, a ping and a type 7 notification over `wss` with the private CA's file and over `ws` on loopback. With another CA, or the bundled roots only, the handshake failed (`UnknownIssuer`). No `ring`, OpenSSL or `aws-lc-fips-sys` in its tree |
| 2. Every crate a client needs passes `just deny` and fits `TM-CRYPTO-1` | **pass, with the amendment below** | `cargo deny check` on a copy of the workspace with each candidate added to `tyr-api`: advisories, bans, licences and sources ok. `tungstenite` brings code outside the allowlist, none of it touching a secret |
| 3. A change notification is identified by structure | **pass** | The integer `Type` of 23.3; no text of a message is read |

#### Candidate crates

| Candidate | Licence | What it adds to `tyr-api`'s normal tree | Verdict |
| :-- | :-- | :-- | :-- |
| `tungstenite` 0.30.0, `default-features = false`, `handshake` | MIT OR Apache-2.0 | `data-encoding` (MIT), `sha1` 0.11.0, `digest`, `block-buffer`, `crypto-common`, `hybrid-array`, `typenum`, `const-oid`, `cpufeatures`, `cfg-if`, `libc`, `rand` 0.10.5, `rand_core`, `chacha20`, `getrandom` 0.4.4; only `tungstenite` and `const-oid` are new in `Cargo.lock` | **recommended**; needs the amendment. It takes any `Read + Write` stream, so `tyr` supplies its own `rustls` stream and enables no TLS feature |
| `tokio-tungstenite` 0.30.0 | MIT | the above, `tokio`, `futures-core`, `futures-sink`, `futures-task`, `futures-util`, `slab` | passes; not used (#198 needed no async client) |
| `fastwebsockets` 0.10.0 | Apache-2.0 | `hyper`, `hyper-util`, `rand` 0.8, `rand_chacha`, `sha1` 0.10, `utf-8` and more | not recommended: `hyper`, and older majors of crypto crates (`TM-CRYPTO-5`) |
| `rmp` 0.8.15 or `rmpv` 1.3.1 (MessagePack) | MIT | `num-traits` | pass; not needed if the reader is `tyr`'s own |

- **Decoder**: the recommendation is a small strict reader of our own, as `tyr-blob` is for CBOR:
  the message has one shape, and the limits of 23.9 are then ours.
- **Static musl build**: the probe (`rustls`, `webpki-roots`, `tungstenite`, `rmpv`) built for
  `x86_64-unknown-linux-musl` as a static PIE with no interpreter and no `NEEDED` entry, 4.50 MB
  stripped against 4.17 MB for the same TLS client without the two crates (+0.33 MB).
  `aarch64-unknown-linux-musl` and macOS were not built.
- **A hand-written client** would add no crate: it needs random masking keys (`getrandom`), SHA-1
  for `Sec-WebSocket-Accept` (which would have to be exposed by `tyr-crypto`, so the allowlist row
  of `sha1` widens anyway), and its own RFC 6455 framing, the part most worth not writing.

#### Amendment text for `TM-CRYPTO-1` (applied by #198)

Change the `sha1` row's purpose to: "HMAC-SHA1 for TOTP (RFC 6238), called from `tyr-crypto`;
and, inside `tungstenite` only, the `Sec-WebSocket-Accept` check of the notification channel
(RFC 6455 section 4), over public values". Add one row:

| Crate | Purpose in `tyr` | Pin |
| :-- | :-- | :-- |
| `rand`, `rand_core`, `chacha20` (transitive, through `tungstenite`) | Frame masking keys (RFC 6455 section 5.3), which are not secrets. No `tyr` crate depends on them directly, and nothing uses them for a key, an IV or an identifier | 0.10, 0.10, 0.10 |

#### Where the client goes

The recommendation confirms the place [crate-layout.md](crate-layout.md) section 6 reserves, inside
`tyr-api`: it already owns the server origin and the loopback rule, the root sets and the account's
CA file, the headers and the access token. `tungstenite` is blocking and needs no async runtime, so
the condition that section names for a new adapter does not arise. A separate crate would have to
share all of the above. #198 put it there.

### 23.11 A cheaper check than `/sync` (read; for a later milestone)

`GET /api/accounts/revision-date`, with the access token, answers a JSON number: the time of the
account's last change in milliseconds since the Unix epoch. The official client compares it with
its last sync and skips the download when it is not newer, unless the sync is forced. It moved on
every write tried, the unannounced ones of 23.3 included (observed). `tyr` calls it in no milestone
yet, and the `/sync` answer carries no equivalent field that `tyr` relies on.

Sources: `VW:src/api/core/accounts.rs` (`revision_date`),
`CL:libs/common/src/platform/sync/default-sync.service.ts`.

### 23.12 What the later issues need

- **#198, the timings**: nothing observed contradicts the values of
  [cli-surface.md](cli-surface.md) section 9.4, which #198 confirmed with their bounds. The default
  debounce of 2 seconds is far above the 170 milliseconds that 50 sequential creates took (23.6),
  and the server sends at least every 15 seconds, so a connection that lasts shows it quickly.
- **#198**: 23.1, 23.2, 23.8 and 23.9 are the contract; every row of 23.8 was to get a test
  against a scripted server. Use the header, not the query. Sync after every connection. Keep the periodic
  sync whatever the channel does (23.3).

### 23.13 How this section was observed

Throwaway containers of `vaultwarden/server:1.38.0` on loopback, and `nginx:1.29-alpine` with one
server block per proxy case and one with a certificate of a private CA made for the run. A second
client written for the test made the changes through the API. The listener was a small script that
printed every frame; the stop-rule probe was a Rust program on the candidate crates. The silent
drop was a local relay that stopped forwarding. Accounts, passwords, keys and certificates were
generated for the run; the probe, the containers and the accounts were removed afterwards, and
nothing of them is in the repository (`TM-LEAK-7`). Not observed: organizations, sends, key
rotation, emergency access, attachments, IPv6, HTTP/2 to a proxy, and macOS.

## 24. SSH key items (`v0.6.0`)

The item type the SSH agent serves ([`ssh-agent-contract.md`](ssh-agent-contract.md)). Targets:
reading on both servers, writing on Vaultwarden (section 21). Everything here is **Read**, from the
sources at the pins of section 2; none of it is observed yet. The stories that implement it run it
against a throwaway Vaultwarden and correct this section where an answer differs.

### 24.1 The wire shape

A cipher of `type` **5** carries the object `sshKey`; `login` is `null`. The other keys are those
of section 9.

| Key of `sshKey` | Content: a type 2 cipherstring of |
| :-- | :-- |
| `privateKey` | the private key, **unencrypted** [OpenSSH private key format](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key), PEM with `\n` line ends |
| `publicKey` | the public key line of RFC 4253 section 6.6: `ssh-ed25519 AAAA...` or `ssh-rsa AAAA...`, optionally followed by a comment |
| `keyFingerprint` | `SHA256:` and the unpadded base64 of the SHA-256 of the public key blob |

The strings are encrypted under the item key, or under the user key when `key` is `null`, like
every other field (section 10.5). The private key has no passphrase of its own: the vault's
encryption is its protection.

- Vaultwarden answers `sshKey: null` for a stored item whose `privateKey`, `publicKey` or
  `keyFingerprint` is missing or empty. `tyr` counts such an item as damaged, as section 9.1 does.
- bitwarden.com bounds the cipherstrings to 5000, 5000 and 1000 characters. Vaultwarden does not
  bound them. An RSA 4096 private key fits the first.
- The official SDK treats `publicKey` and `keyFingerprint` as optional and derives them from the
  private key when absent. `tyr` always derives both from the private key, and needs only
  `privateKey` of an item; a server's stored public key is never what a signature is matched to.

Sources: `SDK:crates/bitwarden-vault/src/cipher/ssh_key.rs` (the formats and the derivation),
`SDK:crates/bitwarden-ssh/src/lib.rs` (`ssh_private_key_to_data`),
`CL:libs/common/src/vault/enums/cipher-type.ts`, `CL:libs/common/src/vault/models/api/ssh-key.api.ts`,
`VW:src/db/models/cipher.rs` (`to_json`), `BW:src/Api/Vault/Models/CipherSSHKeyModel.cs`,
`BW:src/Core/Vault/Models/Data/CipherSSHKeyData.cs`.

### 24.2 Receiving them: the version header

Both servers leave SSH key items out of `/sync` for an old client. Vaultwarden drops every cipher
of type 5 unless the request carries `Bitwarden-Client-Version` of `2024.12.0` or later
(`VW:src/api/core/ciphers.rs`, `sync`); bitwarden.com does the same (section 20.9). So from
`v0.6.0` `GET /api/sync` carries the header with the value of section 4. It adds no
`Bitwarden-Client-Name`. The header may make a server send item types `tyr` does not know; the skip
rules of section 9.1 pass over them.

### 24.3 In a blob cipher

A blob cipher (section 22) of an SSH key has `typeData` with `type` `"sshKey"` and the keys
`privateKey`, `publicKey` and **`fingerprint`** (not `keyFingerprint`), plain text like every string
of a blob. `tyr` reads it and never writes it (section 22.7).

Source: `SDK:crates/bitwarden-vault/src/cipher/blob/v1.rs` (`SshKeyDataV1`).

### 24.4 Writing

The methods and paths are those of section 21.1, and the rules of sections 21.5 to 21.14 apply.

- **Create**: the body of section 21.2 with `type` 5, `sshKey` with all three strings, `name`,
  `key` (a new item key, 21.14 rule 4), and `folderId` and `notes` when given; `login` is absent.
  `privateKey` is what `tyr` generated or imported, re-serialised in the OpenSSH format without
  passphrase; `publicKey` and `keyFingerprint` are derived from it. The comment of a generated key
  is empty; an imported key keeps its comment.
- **Update** (name, notes, folder): the body of section 21.4 built from the cached object, with
  `sshKey` sent back **whole and byte for byte**, in place of `login`. Key material is never
  replaced or re-encrypted. An item whose `sshKey` is `null` is refused before the request: sending
  it back would store nothing.
- **Trash, restore, purge**: section 21.13; they carry no body.
- A server refuses a create or an update of type 5 with no `sshKey` with `400` "Data missing".

Sources: `VW:src/api/core/ciphers.rs` (`CipherData`, `update_cipher_from_data`),
`CL:libs/common/src/vault/models/request/cipher.request.ts` (what the official client sends).

### 24.5 Keys

The official clients generate Ed25519, RSA 3072 and 4096, and ECDSA keys, and import OpenSSH and
PKCS#8 keys. `tyr` generates Ed25519 and RSA 4096 and serves Ed25519 and RSA of 2048 to 4096 bits;
an item with another key type is listed by `item list` and not served.

Source: `SDK:crates/bitwarden-ssh/src/generator.rs` and `import.rs`.
