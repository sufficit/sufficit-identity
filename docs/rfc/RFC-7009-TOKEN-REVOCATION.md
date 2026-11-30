# RFC 7009 — OAuth 2.0 Token Revocation

| | |
|---|---|
| Role | Authorization Server |
| Coverage | **B — Substantial** |
| Origin | OpenIddict; endpoint registered in `src/sts/OpenIddictServerConfiguration.cs:48` |
| Spec | https://www.rfc-editor.org/rfc/rfc7009 |

## Implementation

`POST /connect/revocation`, served entirely by OpenIddict. With mTLS
enabled it gains the alias `/connect/revocation/mtls`
(`src/sts/Features/MtlsProtocolFeature.cs:97`), as required by RFC 8705 §5.

| Requirement | § | Status | Note |
|---|---|---|---|
| Revokes `refresh_token` (MUST) and `access_token` (SHOULD) | 2 | Yes | For a client holding the revocation permission. |
| `token_type_hint` accepted and optional | 2.1 | Yes | — |
| Client authentication | 2.1 | Yes | No `client_id` gets `401 invalid_client`. |
| Client can only revoke its own tokens | 2.1 | Yes, with a different status code | See [deviation](#deviation-another-clients-token). |
| `200 OK` for a non-existent token | 2.2 | Yes | — |
| Cascading revocation of the refresh token | 2.1 | Yes | Revokes the associated authorization. |

## Gap: the permission is not granted by default

A client may call the endpoint only when it holds the revocation permission;
without it the answer is `400 unauthorized_client`, an error code RFC 6749
§5.2 defines and RFC 7009 §2.2.1 inherits. The restriction itself conforms.

No registration path grants that permission on its own: not the management
editor, not the declarative manifest, not dynamic registration. A client
therefore cannot revoke its own refresh token on sign-out until an operator
grants the permission by name
(`src/management/Clients/ClientManagementService.ProtocolEndpoints.cs:30`,
[usage](../usage/USAGE-CLIENT-PROTOCOL-ENDPOINTS.md)). This is why the level
is B and not A: the server supports revocation as section 2 requires, but a
deployment that does nothing has no client able to use it.

Closing the gap means deriving the permission for every client that holds
the `refresh_token` grant, in all three registration paths. Not done.

## Deviation: another client's token

Section 2.1 says a request for a token that "was not issued to the client
making the revocation request" is refused with an error. OpenIddict answers
`200` with an empty body and revokes nothing, the same response section 2.2
prescribes for an invalid token. The token stays active, so nothing is lost
in security, and the caller cannot tell a foreign token from a non-existent
one. The status code differs from the letter of 2.1.

## Revocation outside the endpoint

Besides the RFC, there are three administrative paths that revoke without the client asking:

| Path | Where | Effect |
|---|---|---|
| Credential mutation | `src/sts/CredentialMutationSecurityCoordinator.cs:114-155` | Rotates the security stamp and revokes tokens, authorizations and browser sessions. |
| Session revocation | `src/management/Sessions/` | Ends a user's sessions on all devices. |
| Authorization revocation | `src/management/Authorizations/` | Invalidates the *grant* and the tokens derived from it. |

All three emit a CAEP `session-revoked` signal when SSF is enabled — see
[SPEC-SSF-CAEP-RISC.md](SPEC-SSF-CAEP-RISC.md).

## Tests

`RevocationEndpointPermissionTests` (unauthenticated caller, missing
permission, another client's token, own token), `ClientsControllerTests`
(`Protocol_endpoint_*`), `PasswordResetRevocationTests`,
`SessionsAndAuthorizationsControllerTests`, `RefreshTokenTests`.
