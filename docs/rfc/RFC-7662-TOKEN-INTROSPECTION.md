# RFC 7662 — OAuth 2.0 Token Introspection

| | |
|---|---|
| Role | Authorization Server |
| Coverage | **A — Complete** |
| Origin | OpenIddict; endpoint in `src/sts/OpenIddictServerConfiguration.cs#SetIntrospectionEndpointUris` |
| Spec | https://www.rfc-editor.org/rfc/rfc7662 |

## Implementation

`POST /connect/introspect`, served by OpenIddict. It is the primary
validation path because the deployment defaults to **reference access
tokens** (`UseReferenceAccessTokens()`, `src/sts/OpenIddictServerConfiguration.cs#UseReferenceAccessTokens`):
the value handed to the client is opaque, and only the AS can resolve it.

| Requirement | § | Status | Note |
|---|---|---|---|
| Caller authorization | 2.1 | Yes | Client authentication. No `client_id`, or a confidential `client_id` without its credential, gets `401 invalid_client`. |
| `active` as a mandatory field | 2.2 | Yes | — |
| `active: false` when the caller may not introspect this token | 2.2 | Yes | See [who gets an answer](#who-gets-an-answer). |
| Minimal response for an inactive token | 2.2 | Yes, only `active: false` | Avoids an existence oracle. |
| `scope`, `client_id`, `sub`, `exp` | 2.2 | Yes | Only to an audience of the token. |
| `cnf` for bound tokens | RFC 8705 §3.2 | Yes | mTLS thumbprint carried through. |
| mTLS alias for the endpoint | RFC 8705 §5 | Yes | `/connect/introspect/mtls` (`src/sts/Features/MtlsProtocolFeature.cs:94`). |

## Who gets an answer

Section 2.2 lets the server answer differently to different protected
resources and requires `active: false` when "the protected resource is not
allowed to introspect this particular token". Three conditions decide it, and
only a caller meeting all three sees the token described:

| Caller | Valid token | Response |
|---|---|---|
| No client authentication | any | `401 invalid_client` |
| Authenticated, without the introspection permission | yes | `400 unauthorized_client` |
| Authenticated, with the permission, not an audience of the token | yes | `200 {"active":false}` |
| Public client holding the permission | yes | `200 {"active":false}` |
| Authenticated audience holding the permission | yes | `200` with the token's claims |

The audience is a resource name attached to one of the token's scopes, so a
resource server introspects with a confidential client whose `client_id`
equals that resource name.

An authenticated client without the permission still receives
`200 {"active":false}` for a value that is not a token at all: OpenIddict
resolves the token before it checks the endpoint permission. Nothing about a
real token is disclosed, so this is not an oracle.

## Granting the permission

The introspection permission does not follow from any grant. It is granted
by name, in three equivalent ways described in
[client protocol endpoints](../usage/USAGE-CLIENT-PROTOCOL-ENDPOINTS.md):
the management API
(`src/management/Clients/ClientManagementService.ProtocolEndpoints.cs:18`),
`protocolEndpoints` in the declarative manifest
(`src/management/Provisioning/IdentityProvisioningManifestValidator.cs:44`)
and the client page of the Management UI.

All three refuse it for a public client
(`ClientManagementService.ProtocolEndpoints.cs:73`,
`IdentityProvisioningManifestValidator.cs:286`): section 2.1 requires the
caller to be authorized "to prevent token scanning attacks", and a public
client has nothing to authenticate with. The server would answer such a
client with `active: false` anyway; the refusal keeps an inert permission out
of the client registry.

A resource server that only introspects requests no token itself, so the
manifest accepts a confidential client with `protocolEndpoints:
["introspection"]` and no grant.

## Rate limit

Introspection has its own bucket of 300 requests per minute per IP, separate
from the 30/min bucket shared by the other `POST /connect/*` endpoints
(`src/server/IdentityRateLimitPolicy.cs`, `src/sts/Options/RateLimitOptions.cs:39-40`).
Without that separation, a chatty resource server could consume the issuance
quota.

## Personal access token introspection

There is a dedicated endpoint, `POST /api/account/tokens/introspect`
(`src/sts/Controllers/PersonalTokensController.cs:497`), with a similar
response shape but a different scope: it lets a resource server discover
whether a personal token is still active. It returns `inactive` on any
failure, without distinguishing the cause.

## Tests

`IntrospectionTests`, `IntrospectionEndpointPermissionTests` (every row of
[who gets an answer](#who-gets-an-answer)), `ClientsControllerTests`
(`Protocol_endpoint_*`, `Introspection_is_refused_for_a_public_client`),
`ProvisioningManifestTests` (`Protocol_endpoints_are_validated`,
`A_resource_server_is_provisioned_with_introspection_and_no_grant`),
`PersonalTokensTests`, `MtlsPolicyTests`.
