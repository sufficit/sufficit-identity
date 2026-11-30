# MCP tools `user_token_request` / `user_token_poll`

Date: 2026-11-30 14:00 -03.

## Problem

Agents that needed an access token of the current user with a scope their
stored key lacks improvised the device authorization grant with `curl`:
wrong endpoint (`/connect/device` instead of `/connect/deviceauthorization`),
invalid scopes (`role` instead of `roles`), and fragile polling loops. Weaker
models often never got a usable token.

## Change

- `user_token_request(scopes, purpose?, clientId?)`: the Identity server runs
  the device authorization request itself for a public client that holds the
  device grant (default from `Sufficit:Identity:Mcp:UserTokenClientId`).
  Scopes are checked against the client's `scp:` permissions first; an
  unknown scope comes back with the allowed list (and a `roles` hint).
  `openid` is added automatically. Returns `url`
  (`verification_uri_complete`), `userCode` and `requestId`.
- `requestId` is the device code, client, caller subject and origin, sealed
  with a time-limited DataProtection protector (`Sufficit.Identity.Mcp.UserToken.v1`)
  that expires with the device code. Nothing is stored server-side, so any
  node can answer the poll.
- `user_token_poll(requestId)`: one token-endpoint call; `pending`, `denied`,
  `expired` or `issued` with `accessToken`. Refuses a requestId from another
  subject and a JWT whose `sub` differs from the caller (approved by another
  account). The refresh token is never returned.
- The human approval on the consent page is unchanged; the tool cannot mint
  anything without it.

## Configuration

`Sufficit:Identity:Mcp:UserTokenClientId` — public client with
`ept:device_authorization` and `gt:urn:ietf:params:oauth:grant-type:device_code`.
Without it the agent must pass `clientId`, and the error says so.

## Validation

- `IdentityMcpTests.UserToken`: real device authorization through the test
  server, `pending` poll, tampered requestId, unknown scope with allowed list
  and `roles` hint, confidential client refused.
- Full suite: 2193 passed, 20 skipped, 0 failed.
- Not covered by an automated test: the approved → `issued` path (browser
  consent page).

## Delivery

- 2026-11-30 ~14:10 -03: release `dd419f3b` deployed to eveo-apps, apoint-apps
  and castrum-apps, one node at a time (no migration in the range from
  `1694bfb8`). Each node: service active, `/health/ready` Healthy, static asset
  and `/account/login` 200, no unreadable file under `wwwroot`, no error in the
  journal. Login page opened in headless Chromium without console errors.
- `Sufficit:Identity:Mcp:UserTokenClientId` set in each node's
  `appsettings.Production.json` to the
  deployment's public device-grant client, verified in the `applications`
  table before the change. The pre-change copy taken next to it was removed by
  the deploy swap (the folder is replaced; only listed files survive).
- Not verified in production: an end-to-end call of the three new MCP tools
  by an agent (needs a fresh MCP session).
