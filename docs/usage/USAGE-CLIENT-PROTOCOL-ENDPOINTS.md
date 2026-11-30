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
PUT /api/clients/{clientId}/protocol-endpoints/{endpoint}
Content-Type: application/json

{"expectedVersion":"<version returned when reading the client>"}
```

`endpoint` is `introspection` or `revocation`. The call returns `204`.
Repeating a grant that is already in place returns `204` and records nothing.

## Revoke

```http
DELETE /api/clients/{clientId}/protocol-endpoints/{endpoint}?expectedVersion=<version>
```

Returns `204`, also when the client did not hold the permission.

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
