# Client protocol endpoints: introspection and revocation

Most endpoint permissions follow from a client's grants and are rewritten on
every client update. Two do not: calling the token introspection endpoint
(RFC 7662) and the token revocation endpoint (RFC 7009). They are granted by
name.

## When a client needs introspection

A resource server that receives reference (opaque) access tokens validates
them at `/connect/introspect`. The server answers only when the caller:

- authenticates as a confidential client;
- holds the introspection permission; and
- is an audience of the token, which means its `client_id` equals a resource
  name attached to one of the token's scopes.

For an API named `orders-api`, register the scope with resource `orders-api`
and a confidential client whose `client_id` is `orders-api`, then grant that
client the introspection endpoint. The resource-server package is described
in the [introspection handler guide](../../src/aspnetcore-introspection/README.md).

An API that should receive self-contained JWTs instead needs no introspection
client: set `Sufficit:Identity:Tokens:AccessTokenFormatsByResource:<resource>`
to `Jwt`. Personal tokens are always reference tokens, so an API that accepts
them needs introspection either way.

## Grant

```http
PUT /api/client-protocol-endpoints?clientId={clientId}&endpoint={endpoint}
Content-Type: application/json

{"expectedVersion":"<version returned when reading the client>"}
```

`endpoint` is `introspection` or `revocation`. The call returns `204`.
Repeating a grant that is already in place returns `204` and records nothing.

## Revoke

```http
DELETE /api/client-protocol-endpoints?clientId={clientId}&endpoint={endpoint}&expectedVersion={version}
```

Returns `204`, also when the client did not hold the permission.

The client and the endpoint are named in the query string, not in the path.
Both are required; leaving one out returns `400`.

## Rules

- Requires the capability to update the client.
- `introspection` is refused for a public client with
  `protocol_endpoint_requires_confidential` (`400`): an unauthenticated
  caller would turn the endpoint into a token-scanning oracle.
- Any other endpoint name returns `protocol_endpoint_unsupported` (`400`).
- A stale `expectedVersion` returns `client_changed` (`409`); read the client
  again.
- A client managed by a declarative manifest returns `client_manifest_managed`
  (`409`). The manifest schema does not model these two permissions yet.
- Every other permission, requirement, redirect URI and setting of the client
  is preserved.
- Each change writes a management audit row with reason
  `client_protocol_endpoint_granted` or `client_protocol_endpoint_revoked`
  and the endpoint name in `afterJson`.

## Standards

- **RFC 7662 §2.1**: introspection must authorize its caller. Granting it
  only to confidential clients follows from that. Details and the full
  response matrix: [RFC 7662 conformance](../rfc/RFC-7662-TOKEN-INTROSPECTION.md).
- **RFC 7009 §2.1**: a client revokes its own tokens, public clients
  included, so `revocation` may be granted to a public client. The permission
  is not granted by default; see the gap in
  [RFC 7009 conformance](../rfc/RFC-7009-TOKEN-REVOCATION.md).
- **RFC 9110 §9.3.4 and §9.3.5**: `PUT` and `DELETE` are idempotent here.
  The query string is part of the target URI, so `clientId` plus `endpoint`
  identify one resource.
- **RFC 9110 §13.1.1**: optimistic concurrency uses `expectedVersion` and
  `409`, the convention of the rest of this API, instead of `If-Match` and
  `412`. A house convention, not a protocol requirement.
