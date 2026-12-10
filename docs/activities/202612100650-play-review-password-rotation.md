# Google Play reviewer account: lockout diagnosis and password rotation

Date: 2026-12-10 (UTC)

## Trigger

The owner received the "Security notice for your account" email for
`play-review@sufficit.com.br`: temporary lockout at 2026-12-10 06:31 UTC after
failed password sign-ins.

## Findings

- Account `975dccaf-a24a-4b67-9091-c1e983f7c1fc` (`play-review@sufficit.com.br`,
  created 2026-08-26, no 2FA). The lockout lasted 5 minutes (`lockoutend`
  06:36:58) and is audited as `user_locked_failed_attempts`
  (`managementauditevents` id 38233055).
- Every failed attempt came from Google address space (108.177.24.0/24), only
  for this account, two per day:
  - 2026-12-09 04:25:15 and 04:25:51 from 108.177.24.190;
  - 2026-12-10 06:31:58 and 06:32:33 from 108.177.24.163.
  This is the Google Play review/pre-launch login, not credential stuffing.
- The password configured in Play Console (App content → App access) does not
  match the account. No copy of this account's password existed in the Vault.
- Two other reviewer accounts exist and were not touched:
  `revisor.google@sufficit.com.br` (`a6b685c2…`, password reset by the owner on
  2026-12-09 00:17/00:19 UTC, stored in the owner's personal Vault as
  `google-play/sufficit-phone/reviewer-password`) and
  `hugodeco+playreview@sufficit.com.br` (`2db0b04f…`).
- Unrelated noise found in the same log: account ref `4fupOw7Y`, already locked,
  receives sign-in attempts every 5 minutes from 143.208.224.6 and
  143.208.225.21 (Acesso Point network, ~700 attempts since 2026-12-09). This is
  the known automatic login on that network, handled directly by the owner.

## Change

1. Backed up the previous hash and security stamp on eveo-data:
   `/root/identity-backups/play-review-hash-before-20261210.txt` (0600).
2. Generated a new random password on eveo-ai and stored it in the Vault,
   context `global`, name `google-play/play-review/password` (client
   `sufficit-ai-vault`; read back and compared).
3. Direct SQL on the `identity` database (eveo-data): new ASP.NET Identity v3
   hash (PBKDF2-SHA512, 100,000 iterations, 16-byte salt), new security stamp and
   concurrency stamp, `accessfailedcount = 0`, `lockoutend = NULL`. One row
   updated. The management reset API was not used because it requires an
   operator token with a recent MFA sign-in.

## Validation

- The value resolved from the Vault matches the stored hash (PBKDF2
  verification on eveo-ai: `MATCH`).
- Hash header confirmed as v3/SHA512/100000/16 before and after.

## Rename to app-named addresses (owner request, same day)

Reviewer accounts now carry the app name in a plus address of the owner's mailbox,
so security notices identify the app (same pattern as
`hugodeco+mozilla-review-firefox-20261126@sufficit.com.br`). Rows backed up first in
`/root/identity-backups/play-reviewers-before-rename-20261210.txt` (eveo-data, 0600).

| Id | Before | After | App | Password in Vault |
|---|---|---|---|---|
| `975dccaf…` | `play-review@sufficit.com.br` | `hugodeco+play-review-genius@sufficit.com.br` | Sufficit AI Genius (`br.com.sufficit.genius`; account created 2026-08-26, Play listing week) | `google-play/genius/reviewer-password` (context `global`) |
| `a6b685c2…` | `revisor.google@sufficit.com.br` | `hugodeco+play-review-sufficit-phone@sufficit.com.br` | Sufficit Phone (telephony entitlements) | `google-play/sufficit-phone/reviewer-password` (owner's personal context) |

`username`, `normalizedusername`, `email`, `normalizedemail` and `concurrencystamp`
updated; no other table stores the address. The temporary Vault entry
`google-play/play-review/password` was moved to `google-play/genius/reviewer-password`
and deleted. `hugodeco+playreview@sufficit.com.br` (`2db0b04f…`, created 2026-11-10
right after `revisor.google@`) was left untouched.

Validation: real browser sign-in (headless Chromium) with
`hugodeco+play-review-genius@sufficit.com.br` and the Vault password redirected to
`/manage` with the auth cookie; Identity log `Outcome=Succeeded` at 09:49:52 UTC.
The Sufficit Phone account was not signed in (its password is only readable by the
owner).

## Play Console updated (owner request, same day)

Done in the owner's Chrome through the Genius extension (local browser API), developer
account 6644079079415057805, page App content → Login details (formerly App access):

- **Sufficit AI Genius** (app 4973676162831572822): entry "Google Play review account"
  had `play-review@` and an outdated password. Now
  `hugodeco+play-review-genius@sufficit.com.br` + `google-play/genius/reviewer-password`.
- **Sufficit Phone** (app 4976195209309883525): entry "Reviewer test account" had
  `revisor.google@` and a password that did NOT match the account (the owner's reset of
  2026-12-09 never reached Play Console). Rotated this account too: new random password
  stored in the Vault, context `global`, `google-play/sufficit-phone/reviewer-password`;
  new hash/security stamp applied by direct SQL (previous row in the 0600 backup above).
  The owner's personal-context entry with the same name is now stale.

Validation: after reloading each page, the saved password was checked against the
account hash in the database (`MATCH` for both); real browser sign-in succeeded for
both new addresses. Instructions text and the "full access" checkbox were kept.
