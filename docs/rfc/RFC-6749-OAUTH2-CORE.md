# RFC 6749 — OAuth 2.0 Authorization Framework

| | |
|---|---|
| Role | Authorization Server |
| Coverage | **B — Substantial** |
| Origin | OpenIddict 7.7, configured in `src/sts/OpenIddictServerConfiguration.cs` |
| Spec | https://www.rfc-editor.org/rfc/rfc6749 |

## Implementation

The framework endpoints are registered in
`src/sts/OpenIddictServerConfiguration.cs#SetAuthorizationEndpointUris` and served in
*passthrough* mode: OpenIddict validates the protocol and the
`AuthorizationController` decides on issuance.

| Endpoint | Path | Handler |
|---|---|---|
| Authorization (§3.1) | `/connect/authorize` | `src/sts/Controllers/AuthorizationController.cs#~/connect/authorize` |
| Token (§3.2) | `/connect/token` | `src/sts/Controllers/AuthorizationController.cs#~/connect/token` |

The token endpoint does not implement grant logic directly: it delegates to
`TokenGrantDispatcher`, which resolves an `ITokenGrantHandler` by `grant_type`
(`src/sts/Grants/TokenGrants.cs`). Each grant is its own class.

## Grants

Registered in `src/sts/OpenIddictServerConfiguration.cs#AllowAuthorizationCodeFlow`:

| Grant | §  | Status | Handler |
|---|---|---|---|
| `authorization_code` | 4.1 | Enabled | `UserTokenGrantsHandler` |
| `client_credentials` | 4.4 | Enabled | `ClientCredentialsGrantHandler` |
| `refresh_token` | 6 | Enabled, rotating | `UserTokenGrantsHandler` |
| `urn:ietf:params:oauth:grant-type:device_code` | RFC 8628 | Enabled | `DeviceCodeGrantHandler` |
| `urn:ietf:params:oauth:grant-type:token-exchange` | RFC 8693 | Enabled | `TokenExchangeGrantHandler` |
| `password` | 4.3 | **Off by default** | `PasswordGrantHandler` |
| `implicit` | 4.2 | **Not registered** | — |
| `none` / hybrid | — | **Off by default** | — |

`implicit` is not registered anywhere. `password` and `none` only exist under
`Sufficit:Identity:LegacyGrants`, whose two fields are `false` by default
(`src/sts/OpenIddictServerConfiguration.cs#AllowPasswordFlow`). The rationale and the risk
are covered in [RFC-9700-OAUTH-SECURITY-BCP.md](RFC-9700-OAUTH-SECURITY-BCP.md).

## Key requirements

| Requirement | § | Status | Evidence |
|---|---|---|---|
| Prior registration of `redirect_uri` | 3.1.2.2 | Yes | `src/management/Clients/ClientUriPolicy.cs` |
| Exact match of `redirect_uri` | 3.1.2.3 | Yes (OpenIddict, plain string) | `Rfc9700SecurityBcpTests` |
| `redirect_uri` in the authorization request | 3.1.2.3 | Always required, also when only one is registered (stricter than the section) | `Rfc6749CoreTests` |
| `state` passed back unmodified | 4.1.2 | Yes (OpenIddict) | `Rfc6749CoreTests` |
| One client authentication method per request; `401` with a challenge on failure | 2.3, 5.2 | Yes | `Rfc6749CoreTests` |
| A repeated parameter is refused; an unknown one is ignored | 3.1, 3.2 | Yes | `Rfc6749CoreTests` |
| Token response: `application/json`, `no-store`, `token_type`, `expires_in` | 5.1 | Yes | `Rfc6749CoreTests`, `Rfc9700SecurityBcpTests` |
| No refresh token for `client_credentials` | 4.4.3 | Yes | `Rfc6749CoreTests` |
| Refresh token bound to its client; scope cannot widen | 6 | Yes | `Rfc6749CoreTests` |
| Confidential client authentication | 2.3 | Yes, multiple methods | [RFC-7523-CLIENT-ASSERTION.md](RFC-7523-CLIENT-ASSERTION.md), [RFC-8705-MUTUAL-TLS.md](RFC-8705-MUTUAL-TLS.md) |
| Single-use authorization code | 4.1.2 | Yes (OpenIddict, with reuse detection) | `Rfc9700SecurityBcpTests` |
| `scope` validated against the client | 3.3 | Yes, `oi_scp` permission per client | `src/management/Clients/ClientPermissionPolicy.cs` |
| TLS required | 1.6 | Yes outside Development | `src/sts/OpenIddictServerConfiguration.cs#DisableTransportSecurityRequirement` |
| Errors per §4.1.2.1 / §5.2 | 4.1.2.1, 5.2 | Yes | `TokenGrantDispatcher.ForbidError` |

## Deliberate deviations

- **No implicit/hybrid.** OAuth 2.1 and RFC 9700 remove them; OpenIddict 5+
  deprecates them. Legacy clients need to migrate to `authorization_code` + PKCE.
- **PKCE required** even for confidential clients when
  `Pkce.RequireForAllClients` (the deployment's default), which goes beyond RFC 6749.
- **Rotating, single-use refresh token**, with family-wide revocation on reuse.
  RFC 6749 §6 only permits this; here it's enforced.

### Request errors are shown, not redirected

Section 4.1.2.1 sends authorization errors to the client's redirect URI once
the client and the URI are known to be valid. OpenIddict redirects only
errors raised after the request passed validation (`login_required`,
`access_denied`). Errors found while validating the request
(`invalid_request`, `invalid_scope`, `unsupported_response_type`, PKCE
parameters included) are answered by the server itself with `400`, even when
`client_id` and `redirect_uri` are valid.

The client therefore does not receive those error codes. The behavior is
inherited from OpenIddict and narrows the open-redirector surface that RFC
9700 §4.11 warns about; it is recorded here as a deviation from the letter of
4.1.2.1. Pinned by `Rfc7636PkceTests` (not redirected) and
`Rfc9207IssuerIdentificationTests` (redirected).

### Two error codes differ from section 5.2

Both requests are refused; only the code differs, and both are OpenIddict's:

- A scope the client is not allowed to request is answered `invalid_request`,
  where the section names `invalid_scope`. A scope that does not exist is
  answered `invalid_scope`.
- A refresh request asking for more scope than was granted is answered
  `invalid_grant`, where the section names `invalid_scope`.

## Configuration

| Key | Default | Effect |
|---|---|---|
| `Sufficit:Identity:LegacyGrants:Password` | `false` | Enables the password grant. |
| `Sufficit:Identity:LegacyGrants:None` | `false` | Enables the `none` flow. |
| `Sufficit:Identity:Tokens:RefreshTokenLifetimeDays` | `14` | Refresh token lifetime. |
| `Sufficit:Identity:Issuer` | empty | Fixes `iss`; empty derives it from the request. |

## Tests

`Rfc6749CoreTests` (client authentication, error codes, repeated and unknown
parameters, `state`, required parameters, refresh token binding and scope),
`AuthorizationCodeFlowTests`, `ClientCredentialsTests`, `RefreshTokenTests`,
`PasswordGrantTests`, `DeviceFlowTests`, `TokenExchangeTests`.

## Gaps

- An empty `Sufficit:Identity:Issuer` makes `iss` follow the `Host` header. In
  production it should always be configured.
- The OpenID Foundation conformance suite runs nightly
  (`.github/workflows/conformance.yml`: the OpenID Connect Basic OP plan and
  the FAPI 2.0 plan). There is no certification.
