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

## Limits

- A manifest still cannot create a confidential client in a deployment that
  registers no `IClientSecretResolver`.
- The client edit and create forms do not offer these endpoints; the detail
  page does.
- The UI was not exercised with a screen reader.
