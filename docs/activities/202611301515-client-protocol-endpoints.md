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

- `PUT` and `DELETE /api/clients/{clientId}/protocol-endpoints/{endpoint}`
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

## Limits

- The declarative manifest schema still cannot express these two
  permissions, so a manifest-managed client cannot receive them.
- The Management UI has no control for them; the API is the only surface.
- Not exercised in production yet: an authenticated grant through the new
  route.
