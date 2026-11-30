# Client protocol endpoints in the management API

Requested by the owner on 2026-11-30 after a resource server could not be
given token introspection without a direct database write.

## Problem

The management API created clients but had no way to grant
`ept:introspection` or `ept:revocation`. The permission editor only owns
grants, scopes and the endpoints derived from grants, and the declarative
manifest has the same limit. Two earlier activities
([replica revocation](202610281700-replica-revocation.md),
[UserInfo scope successors](202609101742-userinfo-scope-successors.md))
record the resulting database workaround.

## Change

- `PUT` and `DELETE /api/client-protocol-endpoints?clientId=&endpoint=`
  for `introspection` and `revocation`, with the scope-addition contract:
  expected version, idempotent replay, audit row, manifest-managed clients
  refused, every other client setting preserved.
- Introspection is refused for a public client.
- Usage: [client protocol endpoints](../usage/USAGE-CLIENT-PROTOCOL-ENDPOINTS.md).

## Validation

- `ClientsControllerTests`: grant, replay, stale version, unsupported name,
  revoke, audit rows, public client refused for introspection and accepted
  for revocation.
- `IntrospectionEndpointPermissionTests`: a valid reference token is
  introspected by its audience, refused with `unauthorized_client` once the
  permission is removed, and accepted again when it is restored.
- Full suite: 2204 passed, 20 skipped, 0 failed.

## Delivery

- Commit `22f3d0d5` on `main`.
- 2026-11-30 15:10–15:14 -03: release `22f3d0d5` deployed to apoint-apps,
  castrum-apps and eveo-apps, one node at a time, from a clean `git archive`
  build. No migration in the range from `42434824`.
- Each node after its swap: service active, `/health/ready`, `/account/login`
  and discovery 200 through the socket, no unreadable file under `wwwroot`,
  certificates and per-node settings kept, no `fail:` or `crit:` line in the
  journal, and the new route answering 401 without a token.
- Public discovery and login 200; login page opened in headless Chrome
  without console errors.

## Revision: query string and RFC review

The owner asked for the route without path parameters and for a check
against the RFCs.

- Route moved to the `api/client-protocol-endpoints` family with `clientId`
  and `endpoint` in the query string (commit `b0e3c59f`). The path form was
  live for under an hour, had no caller, and now answers 404.
- The change does not violate RFC 7662, RFC 7009 or RFC 9110. Refusing
  introspection to public clients follows RFC 7662 §2.1.
- The review found two things that predate the change and are now written
  in the conformance documents, each with a test:
  - [RFC 7009](../rfc/RFC-7009-TOKEN-REVOCATION.md): no registration path
    grants the revocation permission, so by default no client can revoke.
    Level lowered from A to B. In the maintainer's deployment on 2026-11-30,
    0 of 61 clients held it, 22 of them with the `refresh_token` grant.
  - Same document: a revocation request for another client's token is
    answered with 200 and no effect, where §2.1 asks for an error.
  - [RFC 7662](../rfc/RFC-7662-TOKEN-INTROSPECTION.md): the response matrix
    by caller, which the document did not state.
- Full suite: 2207 passed, 20 skipped, 0 failed.
- 2026-11-30 ~16:05 -03: release `b0e3c59f` on apoint-apps, castrum-apps and
  eveo-apps, one node at a time, with the same per-node checks as above.

## Outcome for the resource server that started this

Its client is public and manifest-managed, so it could not receive
introspection through the new route, and the manifest path lacks both the
permission and a secret resolver for confidential clients. It was unblocked
by configuration instead: on 2026-11-30 ~16:00 -03 its resource was added as
`Jwt` to `Sufficit:Identity:Tokens:AccessTokenFormatsByResource` in
`appsettings.Production.json` on the three nodes, one node at a time, each
followed by a restart and the same health checks. The previous file is kept
at `/opt/backups/sufficit-identity/appsettings.Production.json.20261130-pre-landing-jwt`
on each node. A device-grant token for that resource then came out as a JWT
with the expected audience and the resource server accepted it.

## Limits

- The declarative manifest schema still cannot express these two
  permissions, so a manifest-managed client cannot receive them.
- The Management UI has no control for them; the API is the only surface.
- Not exercised in production yet: an authenticated grant through the new
  route.
- A manifest cannot provision a confidential client's secret in this
  deployment: no `IClientSecretResolver` other than the one that reports
  itself unavailable is registered.
- Deriving the revocation permission from the `refresh_token` grant, which
  would close the RFC 7009 gap, is not done.
