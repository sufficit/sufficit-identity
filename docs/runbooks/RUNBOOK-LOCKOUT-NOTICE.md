# Runbook: account lockout notice

Use this when someone receives the email "Security notice for your account":
"Your account was temporarily locked on <time> UTC after several sign-in attempts with a
wrong password."

The notice is queued by `PasswordLoginController` when ASP.NET Identity locks the account
after failed password attempts. The lockout is temporary (default 5 minutes) and nobody
signed in. The job is to find out who was typing the wrong password.

## 1. Find the account and the attempts

The audit row is written in the same request as the email:

```sql
SELECT id, occurredatutc, resourceid, reasoncode, afterjson
FROM managementauditevents
WHERE reasoncode = 'user_locked_failed_attempts'
ORDER BY id DESC LIMIT 10;
```

`afterjson` has `lockoutEnd` and `client` (source IP). `resourceid` is the user id.

Every password attempt is logged on the node that served it (check every application
node; the load balancer may spread them):

```bash
journalctl -u <identity-service> --since '<day> 00:00 UTC' --utc -o short-iso --no-pager \
  | grep 'Password sign-in attempt'
# Password sign-in attempt. Outcome=Failed; AccountRef=TvFO0mEW; Ip=108.177.24.163.
```

`AccountRef` is a short non-reversible reference derived from the normalized user name:
it changes when the account is renamed. Match it by time against the audit row, then
group:

```bash
... | grep -o 'Outcome=[A-Za-z]*; AccountRef=[^;]*; Ip=[0-9a-f.:]*' | sort | uniq -c | sort -rn
```

## 2. Classify

| Pattern | Meaning | Action |
|---|---|---|
| One account, few attempts a day, IPs in Google ranges (108.177.0.0/17, 66.249.0.0/16, 74.125.0.0/16) | App store reviewer / pre-launch test using stale credentials | Section 3 |
| One account, the user's usual network | User forgot the password | Nothing; the user recovers it |
| Many accounts, one or few foreign IPs | Credential stuffing | Block the source, lock exposed accounts, see the 2026-12-05 incident activity |
| One locked account, the same IPs every few minutes for days | A device or script with an old saved password | Find the owner of the network; the lockout already contains it |

## 3. Store reviewer accounts

Reviewer accounts carry the store and the app in a plus address of the owner's mailbox,
so the notice says which app it is: `<owner>+<store>-review-<app>@<domain>`
(for example `play-review-genius`). One account per app, password in the Vault,
context `global`, name `<store>/<app>/reviewer-password`.

When the store credentials are stale:

1. Back up the row (`passwordhash`, `securitystamp`) before changing it.
2. Generate a random password on a node that holds a Vault client, write it with
   `PUT /api/vault/secrets/<name>?contextId=global` and read it back.
3. Set the password. Preferred: management API `POST /api/users/{id}/reset-password`
   (audited; needs an operator token with recent MFA). Fallback: direct SQL with an
   ASP.NET Identity v3 hash (byte `0x01`, PRF `2` = HMAC-SHA512, 100000 iterations,
   16-byte salt, 32-byte subkey, base64), plus a new `securitystamp`, a new
   `concurrencystamp`, `accessfailedcount = 0`, `lockoutend = NULL`. Record an activity.
4. Verify the Vault value against the stored hash (PBKDF2 compare), then sign in for
   real through `/account/login`.
5. Update the store form with the same user and password. Google Play: App content →
   Login details (`/app/<id>/app-content/testing-credentials`); there is no API for it.
   After saving, reload and compare the saved password against the hash again.

Renaming an account: update `username`, `normalizedusername`, `email`, `normalizedemail`
(upper case) and `concurrencystamp`; no other table stores the address.

## Reference

- First occurrence: `docs/activities/202612100650-play-review-password-rotation.md`.
- Vault usage: `RUNBOOK-VAULT.md`.
