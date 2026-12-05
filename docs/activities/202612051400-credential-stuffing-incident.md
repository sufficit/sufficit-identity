# Credential-stuffing incident and the two-factor question (2026-12-05)

## What happened

On 2026-12-05, between 05:11 and 11:53 UTC, one client IP (`27.124.53.53`)
ran credential stuffing against the interactive password login
(`POST /account/login/password`) and signed in to 18 customer accounts, many
with weak passwords. Every sign-in landed on `app-node-1`.

Two of those accounts had two-factor authentication enabled and an encrypted
authenticator key in `usertokens` when the incident was reported. The journal
recorded password-only sign-ins for both
(`Password sign-in completed. ... RememberedMfa=False`). That line is written
only when `SignInManager.PasswordSignInAsync` returns `Succeeded`, which would
mean Identity skipped the second factor.

## Root cause of the "2FA bypass": none. 2FA was enrolled after those sign-ins

The journal timeline (app-node-1, America/Sao_Paulo, UTC-3) shows:

| Account | Password-only sign-ins | Authenticator enrolled | After enrollment |
| --- | --- | --- | --- |
| account A | 107, from 02:12:16 to 05:06:46 | `began authenticator setup` 05:06:25, `enabled authenticator two-factor authentication` 05:07:29 | only `MFA completed ... Flow=Authenticator` lines |
| account B | 3, from 02:58:10 to 05:28:49 | enabled 05:29:03 | only `MFA completed` lines |

No password-only sign-in of either account exists after its enrollment.
Before enrollment, `twofactorenabled` was 0, so a password-only sign-in was
correct. The other two nodes logged no password sign-in that day.

The enrollment came from a session opened by the stuffing run. It revoked
220 tokens, 9 authorizations and 105 other browser sessions. Minutes later
the same subject minted two personal access tokens and was denied
`identity.users.read`, `identity.clients.read` and `identity.secrets.manage`
dozens of times (`managementauditevents`, 08:08–08:34 UTC). This is consistent
with the attacker enrolling their own authenticator to keep the accounts.
Both accounts were later locked by an operator, and every token of both
subjects is `revoked`.

Code review agreed with the timeline. `SufficitSignInManager` does not override
`SignInOrTwoFactorAsync`, `IsTwoFactorEnabledAsync` or the remember-me check.
`ProtectedSecretsUserStore` decrypts the authenticator key, so the
authenticator stays a valid provider, and it fails closed: plain text is
refused instead of being read as "no second factor". `TwoFactorSignInEnforcementTests`
now pins this end to end: an account with an encrypted authenticator key gets
`/account/loginwith2fa` and no application cookie, with and without "remember me".

## A real latent bypass: the password grant

`grant_type=password` used `CheckPasswordSignInAsync`, which verifies only the
password and never returns `RequiresTwoFactor`. It issued tokens to
two-factor accounts from the password alone. The grant is disabled in
production (`LegacyGrants:Password=false`), so it was not used in this
incident. The new test failed against the old handler (HTTP 200 with a token).
`PasswordGrantHandler` (now in its own file) refuses a two-factor account with
the same generic `invalid_grant` as a wrong password, and logs a warning.

Other paths reviewed for the same flaw:

- External login and linking: `bypassTwoFactor: false`.
- Re-authentication: always starts a pending second factor.
- Device flow, CIBA and token exchange: they use existing sessions or tokens,
  not passwords.
- Personal Vault reveal: requires an authenticator code.
- Account self-deletion: password check only. It acts on an existing session
  and issues no session.

None of these has the bypass.

## Why existing protection did not stop the stuffing

Production ran `AbuseProtection:Mode=Enforce` with reCAPTCHA on login, and the
client IP was read correctly through the trusted HAProxies. The guard counted
only **failures**, in a **fixed** 15-minute window:

- Stuffing mostly succeeds, one attempt per account, so neither counter filled.
- When the IP reached 20 failures, the guard required verification (logged 91
  times; the attacker never passed reCAPTCHA). Refused attempts were not
  counted, so the window expired 15 minutes after its first failure and the run
  resumed.
- The per-process limiter (30 requests per minute per IP) was far above the
  attacker's pace.

## Changes

- **Distinct accounts per IP** (`CredentialAbuseGuard.RecordAttemptAsync`)
  counts every account an IP reaches the password check for, whatever the
  outcome. It uses a 60-minute sliding window in the shared Redis, and stores
  only HMACs of the account names. From 5 accounts the IP needs human
  verification; from 50 it is refused (`IpAccountsVerificationAfter`,
  `IpAccountsBlockAfter`, `IpAccountsWindowMinutes`).
- **Refusals count**: `RecordRefusalAsync` adds a blocked or unverified attempt
  to the IP's failures. IP windows now slide, so a source that keeps trying
  stays behind verification and eventually reaches the block. Account windows
  stay fixed.
- **Password grant** now uses the same guard. It cannot offer verification, so
  a verification or block decision returns the generic `invalid_grant`.
- **Logging with IP**: every interactive attempt and every password-grant
  attempt logs its outcome, an account reference (HMAC prefix) and the client
  IP. Before, a successful sign-in could not be tied to its IP.
- The abuse-protection types were split into one file per type.

## Validation

- `TwoFactorSignInEnforcementTests`: interactive login demands the second
  factor (passed before and after). The password grant refuses a two-factor
  account (failed before the fix, passes after).
- `CredentialStuffingGuardTests`: escalation by distinct accounts, repeated
  sign-ins of one person count as one account, refusals keep the window open,
  refusals escalate to a block, and fixed versus sliding windows.
- `CredentialStuffingProtectionTests`: end to end, one IP signs in to three
  accounts with the right passwords. The fourth needs verification and passes
  with it. Another IP is unaffected. The password grant from that IP gets
  `invalid_grant`.
- Full suite: 2368 passed, 20 skipped (external MariaDB/Redis/NATS fixtures),
  0 failed. CI and CodeQL passed for `c3b08784`.

## Deployment

Release `20261205T163906Z-c3b0878` (revision
`c3b08784977f6566bed06db13973cb0f752ab6fa`, archive SHA-256
`739c9f02b0d0b0f8da06e481b48b28d415837fb5ed20ad1800cefb0728f2d0ca`) was built
from a clean detached checkout and rolled out with the cluster wrappers.
Before the rollout, all three nodes were uniform at `89315e49`, which is the
rollback baseline. Activation ran on app-node-1, app-node-2 and app-node-3 in
that order. No database migration was needed. During each restart the
direct-node health check briefly returned 502, then recovered.

Checks after activation:

- The uniformity gate passed with the unchanged certificate and JWKS digests.
- Public `/health`, `/health/ready`, discovery and `/account/login` returned
  200.
- No `wwwroot` file was unreadable, and the journal had no errors.
- A probe sign-in with an unknown account returned the generic
  `invalid_credentials`.
- That probe logged `Password sign-in attempt. Outcome=Failed; AccountRef=…;
  Ip=<operator IP>`, so the client IP is resolved through the proxies.

No production account was created to test the second-factor prompt end to end
(production data stays untouched). The automated tests cover that check.

## Open items

- Account owners must reset the two accounts' authenticators (enrolled by the
  attacker) through the administrative MFA reset before unlocking them, and
  rotate the passwords of all 18 accounts.
- ~~Enrolling the first authenticator needs only a password session. An attacker
  holding a password can enroll a second factor and lock the owner out.
  Requiring an email-confirmed step for first enrollment is worth a separate
  decision.~~ Resolved — see *Email-confirmed first authenticator enrollment*
  below.
- The breached-password check applies only when a password is set or changed.
  Existing weak passwords (such as `123456`) stay until each owner changes them.

## Email-confirmed first authenticator enrollment

The incident's second half — the attacker enrolled their own authenticator on
accounts that had none, from a password-only session — is now closed. Enabling
the first authenticator requires proving control of the account's e-mail, so a
stolen password alone can no longer add a second factor.

### Design

- Enrollment runs through one choke point, `AspNetCoreIdentityAccountTwoFactorService`.
  `EnableAsync` is the only code path that calls `SetTwoFactorEnabledAsync(user, true)`;
  management, SCIM, MCP and OpenIddict userinfo only read or disable 2FA, so
  there is no lower-level endpoint to bypass.
- `BeginSetupAsync` now refuses an account without a confirmed e-mail
  (`two-factor-email-unconfirmed`), prepares the authenticator key, then
  dispatches a confirmation code with ASP.NET Identity's e-mail token provider
  (`TokenOptions.DefaultEmailProvider`, purpose `enable-two-factor`) — a short
  security-stamp-bound TOTP. A delivery failure is surfaced
  (`two-factor-email-send-failed`) so the user can retry.
- `EnableAsync(principal, authenticatorCode, emailConfirmationCode)` verifies
  the e-mail code BEFORE the authenticator code, so the key is accepted only
  after the e-mail is proven. Missing/invalid e-mail proof returns
  `two-factor-email-code-required` / `two-factor-email-code-invalid` and 2FA
  stays off.
- The manage UI (`Pages/Manage/TwoFactor.razor`) collects the e-mail code
  alongside the authenticator code and offers a "resend code" action (a fresh
  `BeginSetupAsync`), since the provider code is valid for only a few minutes.

### Decisions

- The requirement is scoped to enrollment. Normal 2FA *login* is untouched (no
  per-login e-mail round-trip). Recovery-code regeneration, disabling and
  authenticator reset keep their existing step-up behaviour; they require an
  already-enabled account and so are not a first-enrollment surface.
- Accounts that already have 2FA are unaffected: `EnableAsync` short-circuits on
  the already-enabled guard before the e-mail gate.
- Re-enrollment after an administrative MFA reset also requires the e-mail proof
  (uniform, no bypass). The admin-reset recovery flow is unchanged otherwise.
- An unconfirmed e-mail is handled gracefully: enrollment is refused with a
  message directing the user to confirm their e-mail first, rather than failing
  opaquely.

### Validation

- `AccountTwoFactorServiceTests`: a correct authenticator code with no e-mail
  code is rejected and 2FA stays off; a wrong e-mail code is rejected; the code
  actually e-mailed by `BeginSetupAsync` (captured end to end via a recording
  sender and parsed from the message) enables 2FA with the authenticator code;
  enrollment is refused when the account e-mail is unconfirmed. Existing
  enable/repeat/reset/recovery tests updated to supply the e-mail proof.
- Normal 2FA login remains covered by `TwoFactorSignInEnforcementTests`
  (unchanged).
- Full suite: 2372 passed, 20 skipped (external MariaDB/Redis/NATS fixtures),
  0 failed.

### Deployment

Not yet rolled out. Code is committed and pushed to `main` (`3ea632fc`); no
database migration is needed. The production deploy environment is not present
in the working session — the `IDENTITY_*` SSH/host/coordinator variables, the
deploy key and the `/protected/releases` packaging path from
`RUNBOOK-CLUSTER-ROLLING-DEPLOY.md` were unavailable — so the rollout was not
attempted rather than guessed.

To release from a clean detached checkout at `3ea632fc`:

```bash
dotnet publish src/server/Sufficit.Identity.Server.csproj -c Release -o publish-net10.0
helpers/package-release.sh /protected/releases
helpers/prepare-cluster-release.sh <archive> <release-name> 3ea632fc...
helpers/activate-cluster-release.sh <release-name> 3ea632fc...
helpers/verify-production-cluster.sh 3ea632fc...
```

Record the release id, archive SHA-256, the rollback baseline (`f437180f`,
the current uniform cluster revision), and per-node `service`/`/health`/
`/health/ready` plus the certificate and JWKS uniformity gate once activated.
