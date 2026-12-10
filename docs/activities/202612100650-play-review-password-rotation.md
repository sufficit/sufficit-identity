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

## Pending (owner)

- Update Play Console → App content → App access with the user
  `play-review@sufficit.com.br` and the Vault value
  `google-play/play-review/password` (context `global`). There is no Android
  Publisher API for this form.
- If the app under review is Sufficit Phone, consider pointing App access to
  `revisor.google@sufficit.com.br` instead, which already has its password in the
  Vault, and keep only one reviewer account per app.
