# bitwarden.com test accounts

`tyr` is verified against bitwarden.com with throwaway accounts that hold no real data (#42,
decision D2; `TM-LEAK-7` in [the threat model](architecture/threat-model.md)). This file says
what they are, who owns them and how they are recovered and rotated. It holds no address, no
password, no secret, no token and no device identifier, and none may be added.

The contracts observed with these accounts are in
[section 20 of the Bitwarden contracts](architecture/bitwarden-contracts.md#20-bitwardencom-us-and-eu).

## Status

**Not settled.** Two things are open, and no scheduled run (#116) starts before both are closed:

- Decision D7 of #42 stopped the bitwarden.com work: an account made today is refused below
  client version `2026.10.1` and uses a key format `tyr` does not read (contracts, sections 20.2
  and 20.11). The accounts stay as they are until the epic is planned again.
- The terms question below: the maintainer asks Bitwarden before the accounts are used by a
  schedule.

## The accounts

| Role | Region | Second factor | Meant for |
| :-- | :-- | :-- | :-- |
| US with TOTP | US (`vault.bitwarden.com`) | authenticator (TOTP) | the weekly live check (#116) |
| EU with TOTP | EU (`vault.bitwarden.eu`) | authenticator (TOTP) | the weekly live check (#116) |
| US without a second factor | US | none | the manual new-device run (#112) only; never a CI secret |

- **Owner**: the maintainer (jaoppb). Nobody else holds the credentials.
- **How they were made**: by hand, by the maintainer, in the web vault of each region, between
  2026-12-18 and 2026-12-19, each with an address of a mailbox the maintainer controls and its
  own generated master password. No script registered anything. The authenticator was turned on
  by hand for the two TOTP accounts.
- **Settings**: everything is the default of a new account. On 2026-12-19 that meant Argon2id
  with 6 iterations, 32 MiB and 4 lanes, and the newer key format (contracts, sections 20.3 and
  20.11). New-device verification is left on.
- **Content**: none yet. Before a check reads a vault, each account gets synthetic login items
  only, in the style of the fixtures of `docs/architecture/cli-acceptance.sh`. Nothing real is
  ever stored in them.
- **Where the credentials are**: in the maintainer's own password manager, one entry per account,
  each holding the address, the master password and, for the TOTP accounts, the authenticator
  secret. They are nowhere else: not in this repository, not in an issue or pull request, not in
  a CI secret. When #116 exists, this section names the repository secrets (names only) that hold
  the two TOTP accounts' values.
- **Open item**: the EU account's address was first registered in the US region by mistake. That
  US registration is not one of the three accounts and is to be deleted.

## Recovery

- **Mailbox**: every account's address is delivered to a mailbox the maintainer controls. That
  mailbox receives new-device codes, sign-in notices and account mail; losing it means the
  account without a second factor can no longer be signed in to from a new device.
- **Lost master password**: there is nothing to recover and nothing worth recovering. Delete the
  account through the "delete account" mail of the web vault, make it again as above, and update
  the dates in this file.
- **Lost authenticator secret**: use the account's two-step recovery code if it was saved in the
  same entry; otherwise delete and remake the account as above.
- **Account closed by Bitwarden**: do not make a replacement before the terms question is
  answered.

## Rotation

Rotate an account's master password and, where it has one, its authenticator secret:

- once a year;
- at once when a value may have been exposed (a log, a pasted terminal, a CI output), or when
  someone other than the maintainer has had access to it;
- when the account is given to another owner.

Steps, for one account:

1. Sign in to the web vault of its region.
2. Change the master password to a newly generated one. This signs every session out and ends
   every remember-device token (contracts, section 20.5).
3. For a TOTP account: turn the authenticator off and on again to get a new secret, and save the
   new recovery code.
4. Update the entry in the password manager.
5. When #116 exists: update the repository secrets named above and run its workflow by hand once.
6. Record nothing but the date here.

Last rotated: never (made 2026-12-18 to 2026-12-19).

## Use within Bitwarden's terms

Read on 2026-12-19: the Bitwarden Terms of Service at <https://bitwarden.com/terms/> (the page
gives 2017-06-01 as its effective date), sections B.2 "Account Requirements" and C.2 "Conduct
Restrictions". This is a plain reading in our own words, not legal advice.

- **Weekly scripted sign-ins: yes.** Section C.2 rules out excessive automated bulk activity and
  putting an undue burden on the servers by automated means. Two sign-ins and two syncs a week
  are neither, and they stay far below the server's rate limit (contracts, section 20.4).
- **How the accounts were made: yes.** Section B.2 requires a human to create an account; a human
  did.
- **Three free accounts under one owner: no, as they stand.** Section B.2 allows one person or
  legal entity one free account. Three throwaway accounts beside the maintainer's own do not fit
  that.
- Section C.2 also rules out misrepresenting one's identity. Whether presenting another client's
  version number falls under it matters to any exception to section 4 of the contracts, and the
  plan for #42 has to weigh it.

Decision (maintainer, 2026-12-19): **ask Bitwarden first.** The maintainer writes to Bitwarden
about test accounts for an open-source client, and #116 waits for the answer. The answer, and the
date, are recorded here.
