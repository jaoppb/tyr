# Bitwarden contracts for `v0.1.0`

## 1. Scope, target server, and non-goals

This document states the Bitwarden wire and cryptography contracts that `tyr` `v0.1.0` relies on.
The target server is Vaultwarden. Everything here was verified against a local Vaultwarden
`1.37.5` (Docker image `vaultwarden/server:1.37.5`, bundled web vault `2026.10.1`) on 2026-12-12,
and against the reference sources pinned in section 2. Other server versions are unverified.

The pins of section 2 were last moved on 2026-12-17 (#103), and the document was re-verified
against them that day; section 15.1 says how. The observations keep the dates they were made on.

`v0.1.0` calls: prelogin, the identity token endpoint (password grant with a TOTP second factor,
and refresh), and `/sync` for read and list. It decrypts the user key, the item keys and the
fields of personal-vault login items.

Non-goals:

- bitwarden.com behaviour (client-version rejection, new-device verification, captcha), SSO,
  API-key sign-in and second factors other than TOTP.
- Organizations and collections, cards, identities, secure notes, SSH keys, attachments, sends.
- Any vault-mutating request, beyond the short constraint list in section 14 (section 17 lists
  the requests the test fixture makes; `tyr` does not).
- Notifications, WebSocket and background sync.
- Implementing remember-device in `v0.1.0` (it is documented in section 7.2 only).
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
| `VW` | `dani-garcia/vaultwarden` | `1.37.5` | `6ed6921cc2b0e03b4d74189574d2a5e71c512e97` | AGPL-3.0 |
| `CL` | `bitwarden/clients` | `web-v2026.11.5` | `d1b0353cbc60759b0638baaf8b37241b436d3a7f` | GPL-3.0 parts |
| `SDK` | `bitwarden/sdk-internal` | `rust-v4.0.0` | `b865d1db0025d9d12bea871a3a131c05aaeed205` | GPL-3.0 option |
| `BW` | `bitwarden/server` | `v2026.11.4` | `36b47626c1d3924dc2f5a406aa2883f04359b94d` | AGPL-3.0 |

The pinned `VW` tag matches the server image used for verification. The pinned `CL` tag is a
newer web release than the web vault bundled in that image (`2026.10.1`); the document
cites `CL` only for client-side behaviour, which is read at the pin.

`BW` is the official server (#42, decision D1), pinned so that the bitwarden.com contracts of
`v0.2.0` (#110) can cite its behaviour. This document cites no `BW` path yet, so its entry in
`references.json` has an empty `cited_paths` list.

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

No client name or version HTTP header is needed on Vaultwarden `1.37.5`: token, refresh and
`/sync` all succeed without any `Bitwarden-Client-*` header. `v0.1.0` sends none; if a future
server version demands them, they carry `tyr`'s own name and version, never another product's.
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
For later milestones, observed once by hand on the local server:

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
- **Headers**: `User-Agent: tyr/<version>` and `Accept: application/json`; no `Bitwarden-Client-*`
  header (section 4). The token request is `application/x-www-form-urlencoded`, the prelogin
  request `application/json`.
- **`twoFactorRemember` is never sent** (section 7.2). The second-factor request repeats the first
  with `twoFactorProvider=0` and `twoFactorToken`, and the same device identifier.
- **The `Kdf*` fields of the token answer are ignored**: the prelogin values are used, so one
  account has one set of parameters per login.
- **Secrets in bodies** (`TM-MEM-12`): a secret field that is not a plain JSON string (for
  example one with an escape sequence) is "not understood", so the secret is borrowed from the
  buffer and copied once into a zeroizing type. An answer is read up to 1 MiB.
- **Proxy variables are ignored**, and the trust roots are the bundled ones plus the account's CA
  file (`TM-NET-4`, `TM-NET-6`). The client library takes one root set per agent, so `tyr` tries
  the bundled roots first and, only when the certificate is not accepted and the account has a CA
  file, the same request again with that file's certificates. A handshake that fails
  verification sends no request, so the two attempts together accept exactly what the union of
  both root sets accepts.

## 9. `/sync`

Request: `GET /api/sync` with `Authorization: Bearer <access_token>`. The query flag
`excludeDomains=true` is accepted; it empties the `domains` field of the response. Without a valid
token the server returns `401`.

Top-level keys (observed, `camelCase`): `object`, `profile`, `folders`, `ciphers`, `collections`,
`policies`, `policiesNew`, `sends`, `domains`, `userDecryption`. `v0.1.0` reads only `profile`,
`folders` and `ciphers`.

Needed from `profile`: `key` only (the protected user key, identical to the token response
`Key`); `email` and `id` are not read. Needed from each folder: `id`, `name` (encrypted),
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
carry empty placeholder objects for the other cipher types and an `uriChecksum` per URI; neither
is used.

The observed web vault attaches an item key to every new login item it creates, including items
created through its import tool. So in practice every cipher `v0.1.0` meets carries `key`.

Sources: `VW:src/api/core/ciphers.rs` (`sync`), `VW:src/db/models/cipher.rs` (cipher JSON),
`VW:src/db/models/folder.rs` (folder JSON).

### 9.1 Client handling of `/sync`

How `tyr` reads section 9 (decided in #35). As in section 8.1, an answer is classified by status
and structure, never by message text.

- **Request**: `GET /api/sync?excludeDomains=true`, `Authorization: Bearer <access token>` (the
  header value is built in a zeroizing buffer), the headers of section 8.1, no body and no
  `Bitwarden-Client-*` header. The client configuration is the one of section 8.1: no redirect, no
  proxy, 30-second timeout, the bundled roots and then the account's CA file.
- **Limit**: the answer is read up to 64 MiB; every other answer keeps its 1 MiB limit.

| Answer | Result |
| :-- | :-- |
| `200`, a JSON object with arrays `folders` and `ciphers` | fetched |
| `401` | unauthorized: refresh once, retry once, then `sync_failed` (section 8) |
| `429` | rate limited |
| connection, DNS or timeout failure | unreachable |
| TLS or certificate failure, unusable CA file | certificate not accepted |
| anything else: 3xx, `400`, `403`, `404`, `5xx`, not JSON, a missing array, a known field of the wrong JSON type, over 64 MiB | not understood |

- **Skip rules** (silent, not counted): a cipher whose `type` is not 1, whose `organizationId` is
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

The vectors belong to the `VW` pin: they are regenerated when it moves (section 15). The pin bump
of 2026-12-17 left `VW` at `1.37.5`, so the file is the one generated on 2026-12-12.

Cases (per KDF unless noted): master key; master password hash; stretched master key; user-key
unwrap; field decryption under the user key (a folder name); item-key unwrap; field decryption
under the item key (name, username, password, TOTP secret, URI, notes); a field of an item-key
cipher refused under the user key; and negative cases built from those strings: a flipped MAC
byte, ciphertext byte or IV byte, the unauthenticated type prefix, a removed type, an RSA type,
an unknown type, and three malformed forms, each with its expected rejection class.

Gap, stated plainly: the web vault always attaches an item key, so no official-client cipher
without an item key exists, and no password-under-the-user-key vector exists. The user-key field
case therefore uses a folder name. The "no item key" path in section 10.5 follows the reference
reading but has no official-client vector.

## 14. Write-path constraints for later milestones

Not contracts; constraints to respect when writes are specified:

- Round-trip unmodelled fields: a write must preserve cipher fields `tyr` does not model.
- Honour the revision date: the server rejects updates based on a stale `revisionDate`.
- Preserve item keys: never drop or re-wrap an existing `key` without rewriting its fields.
- Never downgrade the encryption type of any string.
- Never write a cipher type or field that `v0.1.0` skips on read.

## 15. Drift-sensitive values and the pin-bump rule

Every value below was taken from a reference at its pin, or observed on `1.37.5`. The `Verified`
column is the date of the last check against the pins of section 2 (section 15.1).

| Value | Where it matters | Citation | Verified |
| :-- | :-- | :-- | :-- |
| PBKDF2 prelogin minimum 5000 | section 12 | `CL:libs/legacy-crypto/src/models/kdf-config.ts` | 2026-12-17 |
| Argon2id prelogin minimums 2 / 16 MiB / 1 | section 12 | `CL:libs/legacy-crypto/src/models/kdf-config.ts` | 2026-12-17 |
| Official setting maxima (basis of the ceilings) | section 12 | `CL:libs/legacy-crypto/src/models/kdf-config.ts` | 2026-12-17 |
| Command-line device types 24 and 25 | section 4 | `CL:libs/common/src/enums/device-type.enum.ts` | 2026-12-17 |
| Accepted `client_id`, required form fields, scope string | section 4 | `VW:src/api/identity.rs` | 2026-12-17 |
| Cipherstring type numbers (0, 2, 3 to 7) | section 11 | `CL:libs/legacy-crypto/src/enums/encryption-type.enum.ts` | 2026-12-17 |
| Second-factor provider numbers | section 7 | `VW:src/db/models/two_factor.rs` | 2026-12-17 |
| `/sync` field names and casing | section 9 | `VW:src/api/core/ciphers.rs` | 2026-12-17 |
| Argon2 salt hashing, HKDF info strings, hash iterations | section 10 | `SDK:crates/bitwarden-crypto/src/keys/kdf.rs` | 2026-12-17 |
| Item-key handling | section 10.5 | `CL:libs/common/src/vault/services/cipher.service.ts` | 2026-12-17 |
| Registration fields, the KDF bounds the server enforces | section 17.1, 17.2 | `VW:src/api/core/accounts.rs` | 2026-12-17 |
| Authenticator enable flow (verification token bound to the seed) | section 17.3 | `VW:src/api/core/two_factor/authenticator.rs` | 2026-12-17 |
| Cipher-create fields (`encryptedFor`, `key`, `login`) | section 17.5 | `VW:src/api/core/ciphers.rs` | 2026-12-17 |
| TOTP secret forms, Steam alphabet and order, defaults | section 18 | `SDK:crates/bitwarden-vault/src/totp.rs`, `CL:libs/common/src/vault/services/totp.service.ts` | 2026-12-17 |
| URI match rule numbers, the default rule, per-rule comparison, the `google.com` exception | section 19 | `CL:libs/common/src/models/domain/domain-service.ts`, `CL:libs/common/src/vault/models/view/login-uri.view.ts`, `CL:libs/common/src/platform/misc/utils.ts` | 2026-12-17 |
| `uris[].match` is a number or `null` on the wire | sections 9, 19.1 | `VW:src/db/models/cipher.rs` | 2026-12-17 |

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

## 16. Document the protocol first

The Bitwarden protocol for a feature is documented here, or in that milestone's contract
document, before any issue implements API integration for it.

## 17. Fixture contracts (used by the test seeder, not by `tyr`)

`tyr` `v0.1.0` calls none of the endpoints in this section. They exist so that the live contract
test (`tests/live/`, #87) can build a throwaway fixture on a local Vaultwarden: accounts, a second
factor, a folder and login items. Section 14 still governs any future write path of `tyr`; nothing
here relaxes it. "Observed" in this section means observed on Vaultwarden `1.37.5`
(`vaultwarden/server:1.37.5`) on 2026-12-15, by omitting each field in turn and reading the
status; the fixture itself is the proof that the whole sequence works. Every call is JSON unless
stated, and the authenticated calls carry `Authorization: Bearer <access_token>` from a section 6
sign-in. Sources are `VW:` paths at the pin of section 2.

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

   The asymmetric key pair (`keys`, with `encryptedPrivateKey` and `publicKey`) is optional: an
   account registered without it signs in, syncs (`profile.privateKey` is `null`) and decrypts
   exactly as in sections 6 to 10. The seeder therefore generates no RSA key. This differs from
   the official web client, which always sends one.

   Read at the pin, not exercised: the server also accepts a newer body shape that nests the hash
   in a `masterPasswordAuthentication` object and the key in a `masterPasswordUnlock` object. The
   flat shape above is the one the seeder sends.

Sources: `VW:src/api/identity.rs` (`register_verification_email`, `register_finish`),
`VW:src/api/core/accounts.rs` (`register`, `RegisterData`), `VW:src/auth.rs` (the registration
token claims).

### 17.2 KDF parameters at registration

Registration carries the KDF parameters, so a separate request to change them is not needed. The
server enforces its own bounds, which differ from the client floor of section 12: PBKDF2 needs at
least 100,000 iterations (`400` below, observed with 99,999); Argon2id needs `kdfIterations` of at
least 1, `kdfMemory` from 15 to 1024 (MiB) and `kdfParallelism` from 1 to 16, and both of the
last two are required (`400` when omitted, observed for memory, or outside, observed with 8 MiB).
The seeder picks values inside both the server bounds and the floor and ceiling of section 12.

Source: `VW:src/api/core/accounts.rs` (`set_kdf_data`).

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

### 17.5 Creating a login cipher

`POST /api/ciphers`, body (camelCase):

| Field | Value | Observed requirement |
| :-- | :-- | :-- |
| `type` | `1` (login) | Required (`422`) |
| `name` | cipherstring | Required (`422`) |
| `encryptedFor` | the user id (`profile.id` of `/sync`, section 9) | Required (`422`); another user's id is `422` |
| `login` | object with `username`, `password`, `totp` (cipherstrings or `null`) and `uris` (array of `{"uri": cipherstring, "match": <number or null>}`; the seeder sends a number for one URI, section 19) | Required for a login (`400` without it) |
| `key` | the wrapped item key (section 10.5) or `null` | Optional: the field may be absent, `null`, or a cipherstring |
| `folderId` | a folder id, or `null` | Optional |
| `notes` | cipherstring or `null` | Optional |
| `fields`, `favorite`, `reprompt` | `[]`, `false`, `0` | Optional; sent for parity with the web client |

The answer is `200` with the cipher, including its `id`. Observed: the server accepts a cipher
with `key: null`, whose fields are then under the user key (section 10.5), and does not check
that any field is a cipherstring. Section 13 notes that no official client creates the
`key: null` form today, so a later server may refuse it; the seeder reports that as a seeding
failure.

Source: `VW:src/api/core/ciphers.rs` (`post_ciphers`, `CipherData`).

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

### 17.7 Container settings the fixture relies on

| Variable | Value | Why |
| :-- | :-- | :-- |
| `SIGNUPS_ALLOWED` | `true` (the default) | 17.1 needs signups open; `SIGNUPS_VERIFY` stays `false` and no mail is configured |
| `LOGIN_RATELIMIT_SECONDS`, `LOGIN_RATELIMIT_MAX_BURST` | `1`, `1000` | The default allows a burst of ten sign-in requests a minute (section 6); the test signs in many times from one address |
| `DATA_FOLDER` (the `/data` volume of the image) | a tmpfs mount, no volume | The fixture lives only as long as the container |

Source: `VW:src/config.rs` (the settings above) and `VW:src/ratelimit.rs`.

## 18. Item TOTP secret formats

`tyr item totp` (#38) prints the current code of a login item's TOTP secret, and the agent computes
it (#92; `ipc-contract.md` section 6.7). The decrypted secret is the text an official client stores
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
agent decides which items match (`ipc-contract.md` section 6.8). This section states the rules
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
