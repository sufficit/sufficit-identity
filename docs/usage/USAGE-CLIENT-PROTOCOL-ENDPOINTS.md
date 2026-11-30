# Client protocol endpoints: introspection and revocation

Most endpoint permissions follow from a client's grants and are rewritten on
every client update. Two are handled apart: calling the token introspection
endpoint (RFC 7662) and the token revocation endpoint (RFC 7009).

- **Introspection** is always granted by name.
- **Revocation** needs nothing for a client that holds the `refresh_token`
  grant: the server lets it revoke its own tokens. Any other client is
  granted revocation by name.

There are three ways to grant by name: the management API, the declarative
manifest and the Management UI. They apply the same rules.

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

Returns `204`, also when the client did not hold the permission. The one
exception is revocation on a refresh-token client; see the rules.

The client and the endpoint are named in the query string, not in the path.
Both are required; leaving one out returns `400`.

## Rules

- Requires the capability to update the client.
- `introspection` is refused for a public client with
  `protocol_endpoint_requires_confidential` (`400`): an unauthenticated
  caller would turn the endpoint into a token-scanning oracle.
- Revoking `revocation` from a client that holds the `refresh_token` grant is
  refused with `protocol_endpoint_implied` (`400`): the server would keep
  allowing it. Remove the grant instead.
- Any other endpoint name returns `protocol_endpoint_unsupported` (`400`).
- A stale `expectedVersion` returns `client_changed` (`409`); read the client
  again.
- A client managed by a declarative manifest returns `client_manifest_managed`
  (`409`); change the manifest instead.
- Every other permission, requirement, redirect URI and setting of the client
  is preserved.
- Each change writes a management audit row with reason
  `client_protocol_endpoint_granted` or `client_protocol_endpoint_revoked`
  and the endpoint name in `afterJson`.

## Declarative manifest

A client entry accepts `protocolEndpoints`, a list holding `introspection`,
`revocation` or both:

```json
{
  "clientId": "orders-api",
  "clientType": "confidential",
  "secretReference": "identity/clients/orders-api/v1",
  "protocolEndpoints": [ "introspection" ]
}
```

- `introspection` requires `clientType` `confidential`.
- A client that declares `introspection` may declare no grant at all; every
  other client still needs at least one.
- Omitting the field leaves an existing manifest unchanged.

## Management UI

The client page shows a **Token endpoints** section with the state of both
endpoints and, when the client is not managed by a manifest, a button to
allow or remove each. Revocation shows as allowed without a button for a
client that uses refresh tokens.

## Standards

- **RFC 7662 §2.1**: introspection must authorize its caller. Granting it
  only to confidential clients follows from that. Details and the full
  response matrix: [RFC 7662 conformance](../rfc/RFC-7662-TOKEN-INTROSPECTION.md).
- **RFC 7009 §2**: revocation of refresh tokens must be supported, so a
  client holding the `refresh_token` grant may always revoke, public clients
  included. See [RFC 7009 conformance](../rfc/RFC-7009-TOKEN-REVOCATION.md).
- **RFC 9110 §9.3.4 and §9.3.5**: `PUT` and `DELETE` are idempotent here.
  The query string is part of the target URI, so `clientId` plus `endpoint`
  identify one resource.
- **RFC 9110 §13.1.1**: optimistic concurrency uses `expectedVersion` and
  `409`, the convention of the rest of this API, instead of `If-Match` and
  `412`. A house convention, not a protocol requirement.
