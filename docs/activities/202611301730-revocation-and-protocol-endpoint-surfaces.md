# Revocation for refresh-token clients, manifest and UI for protocol endpoints

Requested by the owner on 2026-11-30, closing the three limits left by
[client protocol endpoints in the management API](202611301515-client-protocol-endpoints.md).

## Changes

- **Revocation.** The server now lets every client that holds the
  `refresh_token` grant call the revocation endpoint. OpenIddict's permission
  check for that endpoint is replaced by
  `AllowRevocationForRefreshTokenClients`; the explicit permission still
  admits clients without refresh tokens. Decided at request time, so stored
  clients are not rewritten and every registration path is covered.
- **Management API.** Taking revocation away from a refresh-token client is
  refused with `protocol_endpoint_implied`.
- **Declarative manifest.** Client entries accept `protocolEndpoints`
  (`introspection`, `revocation`). Introspection requires a confidential
  client, and a client that only introspects may declare no grant.
- **Management UI.** The client page has a "Token endpoints" section with the
  state of both endpoints and allow/remove actions, in English and pt-BR.
  The service interface moved to the application abstractions so the UI can
  call it without referencing the management implementation.
- **Conformance documents.** [RFC 7009](../rfc/RFC-7009-TOKEN-REVOCATION.md)
  back to level A with the rule stated;
  [RFC 7662](../rfc/RFC-7662-TOKEN-INTROSPECTION.md) lists the three ways to
  grant introspection.

## Validation

- `RevocationEndpointPermissionTests`: a public client holding only the
  `refresh_token` grant revokes its own refresh token and can no longer
  redeem it; a client with neither the grant nor the permission is still
  refused.
- `ProvisioningManifestTests`: validation errors for a public introspecting
  client, an unknown endpoint and a grantless client without introspection;
  a resource server provisioned with introspection and no grant; replay
  without changes.
- `ClientsControllerTests`: `protocol_endpoint_implied`.
- Full suite: 2219 passed, 20 skipped, 0 failed.
- Management UI reviewed in a browser against a disposable local server
  (MariaDB and Redis containers, three example clients) at 1360 px and
  390 px: states for confidential, public with refresh tokens and public
  without; allow and remove with confirmation and toast; audit rows written.

## Delivery

- Commit `d4be0d7a` on `main`.
- 2026-11-30: release `d4be0d7a` deployed to apoint-apps, castrum-apps and
  eveo-apps, one node at a time, from a clean `git archive` build. No
  migration and no lock file change in the range from `d798e2c7`. Each node
  after its swap: service active, `/health/ready`, `/account/login` and
  discovery 200, no unreadable file under `wwwroot`, certificates and
  per-node settings kept, no `fail:` or `crit:` line in the journal.
- Production check with a real access token issued to a public client that
  holds the `refresh_token` grant and no revocation permission:
  - before the deploy, `POST /connect/revocation` answered
    `400 unauthorized_client`;
  - after it, the same request answered `200`, and UserInfo went from `200`
    to `401` for that token.
- Login page opened in headless Chrome without console errors.

## Limits

- A manifest still cannot create a confidential client in a deployment that
  registers no `IClientSecretResolver`.
- The client edit and create forms do not offer these endpoints; the detail
  page does.
- The UI was not exercised with a screen reader, and the new section was
  reviewed on the local server only, not on the production Management.
- A resource server that validates JWTs locally keeps accepting a revoked
  token until it expires; only introspection sees the revocation at once.
