# RFC 7009 — OAuth 2.0 Token Revocation

| | |
|---|---|
| Role | Authorization Server |
| Coverage | **A — Complete** |
| Origin | Mixed: OpenIddict endpoint (`src/sts/OpenIddictServerConfiguration.cs#SetRevocationEndpointUris`), in-house caller authorization |
| Spec | https://www.rfc-editor.org/rfc/rfc7009 |

## Implementation

`POST /connect/revocation`, served by OpenIddict except for the decision of
which clients may call it (see [who may revoke](#who-may-revoke)). With mTLS
enabled it gains the alias `/connect/revocation/mtls`
(`src/sts/Features/MtlsProtocolFeature.cs:97`), as required by RFC 8705 §5.

| Requirement | § | Status | Note |
|---|---|---|---|
| Revokes `refresh_token` (MUST) and `access_token` (SHOULD) | 2 | Yes | See [who may revoke](#who-may-revoke). |
| `token_type_hint` accepted and optional | 2.1 | Yes | — |
| Client authentication | 2.1 | Yes | No `client_id` gets `401 invalid_client`. |
| Client can only revoke its own tokens | 2.1 | Yes, with a different status code | See [deviation](#deviation-another-clients-token). |
| `200 OK` for a non-existent token | 2.2 | Yes | — |
| Cascading revocation of the refresh token | 2.1 | Yes | Revokes the associated authorization. |

## Who may revoke

OpenIddict admits to this endpoint only a client holding the explicit
revocation permission, and no registration path grants it. Left alone, no
client could revoke anything, which defeats section 2 ("implementations MUST
support the revocation of refresh tokens"). The built-in check is therefore
replaced (`src/sts/Security/AllowRevocationForRefreshTokenClients.cs:41`,
registered at `src/sts/OpenIddictServerConfiguration.cs#AllowRevocationForRefreshTokenClients.Descriptor`):

| Client | May call the endpoint |
|---|---|
| Holds the `refresh_token` grant | Yes, always |
| Holds the explicit revocation permission | Yes |
| Neither | No: `400 unauthorized_client` (RFC 6749 §5.2, inherited by RFC 7009 §2.2.1) |

The rule reads the grant at request time, so it covers every client however
it was registered and needs no change to stored clients. A client without
refresh tokens (for example one using only `client_credentials`) receives the
explicit permission by name through the management API, the declarative
manifest (`protocolEndpoints`) or the client page in the Management UI; see
[client protocol endpoints](../usage/USAGE-CLIENT-PROTOCOL-ENDPOINTS.md).
The management API refuses to take the permission away from a client that
holds the `refresh_token` grant, since doing so would change nothing
(`src/management/Clients/ClientManagementService.ProtocolEndpoints.cs:62`).

Which tokens a caller reaches is unchanged: only its own.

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

`RevocationEndpointPermissionTests` (unauthenticated caller, client with
neither grant nor permission, another client's token, own token, public
refresh-token client revoking its own refresh token), `ClientsControllerTests`
(`Protocol_endpoint_*`, `Revocation_cannot_be_taken_from_a_refresh_token_client`),
`ProvisioningManifestTests` (`Protocol_endpoints_*`, `A_resource_server_*`), `PasswordResetRevocationTests`,
`SessionsAndAuthorizationsControllerTests`, `RefreshTokenTests`.
