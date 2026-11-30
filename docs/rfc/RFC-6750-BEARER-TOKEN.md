# RFC 6750 — OAuth 2.0 Bearer Token Usage

| | |
|---|---|
| Role | Authorization Server and Resource Server (in-house APIs) |
| Coverage | **A — Complete** |
| Origin | OpenIddict (issuance and validation), in-house for management challenges |
| Spec | https://www.rfc-editor.org/rfc/rfc6750 |

## Implementation

The token is delivered as `Bearer` in the `token_type` of the token
endpoint's response, except when there's a proof-of-possession binding — then it becomes `DPoP`
(`src/sts/Dpop/DpopTokenHandlers.cs`, handler `AttachDpopTokenType`).

Identity's own APIs (management, SCIM, personal tokens, MCP) consume the
same token via `OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme`,
declared in the policies at `src/management/ServiceCollectionExtensions.cs:211-236`
and `src/scim/ScimServiceCollectionExtensions.cs:52-56`.

## Requirements

| Requirement | § | Status | Evidence |
|---|---|---|---|
| Token in the `Authorization: Bearer` header | 2.1 | Yes | `Rfc6750BearerTokenTests` |
| Token in a form-encoded body | 2.2 | Yes, accepted at UserInfo | `Rfc6750BearerTokenTests` |
| Token **not** accepted in query string | 2.3 | Yes, `400` with `error="invalid_request"` | `src/sts/Tokens/AccessTokenTransport.cs#RejectAccessTokenInQueryString`, `Rfc6750BearerTokenTests` |
| `WWW-Authenticate: Bearer` on 401, without an error code when no credentials were sent | 3 | Yes | `Rfc6750BearerTokenTests` |
| `error="invalid_token"` on invalid token | 3.1 | Yes (OpenIddict) | `Rfc6750BearerTokenTests` |
| `WWW-Authenticate` with `error="insufficient_scope"` and `scope` on 403 | 3, 3.1 | Yes | `src/management/Authorization/ManagementAuthorizationMiddlewareResultHandler.cs#insufficient_scope`, `ManagementAuthorizationResponseTests` |
| TLS required | 5.3 | Yes outside Development | — |

## Correction: the 403 had no challenge

Until 2026-11-30 a token without the required scope received `403` with a
Problem Details body and no `WWW-Authenticate` header, although this document
and two others stated otherwise. Section 3 requires the header whenever the
token "does not enable access". The policy handler now sends
`Bearer error="insufficient_scope"` with the missing scope, and keeps the
body. A token without the required second factor receives
`Bearer error="insufficient_user_authentication"` (RFC 9470 §3); the optional
`acr_values` and `max_age` of that RFC are not sent.

## Notable detail

The 401 challenge for the MCP plan adds `resource_metadata` to the
`WWW-Authenticate` header, which is what the MCP authorization specification
requires — see [RFC-9728-PROTECTED-RESOURCE-METADATA.md](RFC-9728-PROTECTED-RESOURCE-METADATA.md).

## Tests

`Rfc6750BearerTokenTests`, `IntrospectionTests`, `ManagementAuthorizationResponseTests`,
`PublicAuthenticationBoundaryTests`, `McpTests`.
