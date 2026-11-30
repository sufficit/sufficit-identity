# RFC 9068 — JWT Profile for OAuth 2.0 Access Tokens

| | |
|---|---|
| Role | Authorization Server |
| Coverage | **B — Substantial** |
| Origin | Mixed |
| Spec | https://www.rfc-editor.org/rfc/rfc9068 |

## Two formats coexisting

The deployment enables `UseReferenceAccessTokens()`
(`src/sts/OpenIddictServerConfiguration.cs#UseReferenceAccessTokens`), so the **default is
reference tokens** — opaque, validated via introspection. The JWT profile is
applied selectively.

The choice is made per client **and** per resource, decided in
`src/sts/Tokens/AccessTokenFormatPolicy.cs`, triggered by the
`ApplyAccessTokenFormat` handler (`src/sts/OpenIddictServerConfiguration.cs#ApplyAccessTokenFormat.Descriptor`).

| Configuration | Effect |
|---|---|
| `Tokens:AccessTokenFormatsByClient` | Format per `client_id` |
| `Tokens:AccessTokenFormatsByResource` | Format per resource/audience |
| `Tokens:UseReferenceAccessTokens` | Global fallback (`true`) |

Both maps are validated at startup
(`src/sts/ServiceCollectionExtensions.Validation.cs#AccessTokenFormatsByResource`), so an invalid
value fails the process instead of silently falling back.

## Claims of the profile

When the format is JWT, the token carries `iss`, `exp`, `aud`, `sub`,
`client_id`, `iat`, `jti` (OpenIddict) and the authorization claims projected
by `GrantOperations.GetDestinations` — `scope`, `roles` when the scope allows
it, and the application claims mapped by `ClaimScopeMap`.

For `client_credentials` tokens, the client registration's *entitlements* are
stamped as an authorization claim explicitly destined for the access token
(`ClientCredentialsGrantHandler`), which is the intended use under §2.2.3.1.

## Requirements

| Requirement | § | Status |
|---|---|---|
| `iss`, `exp`, `aud`, `sub`, `client_id`, `iat`, `jti` | 2.2 | Yes |
| Asymmetric signature | 4 | Yes, `RS256`/`PS256`/`ES256` |
| `typ: at+jwt` in the header | 2.1 | Yes, stamped by OpenIddict and pinned by a test |
| Identity claims limited by scope | 2.2.3.1 | Yes |
| `scope` claim | 2.2.3 | Yes |
| Authorization claims (`groups`, `roles`, `entitlements`) | 2.2.3.1 | Yes |
| Reject a token without `aud` at the RS | 4 | Resource server's responsibility |

## About `typ: at+jwt`

The header is stamped by OpenIddict, not by code in this repository. It is
pinned by `FirstPartyUserScopeTests`
(`src/tests/FirstPartyUserScopeTests.cs#at+jwt`), which issues a JWT access
token for a resource configured as `Jwt` and reads the header.

## Tests

`Rfc9068JwtAccessTokenTests` (the header type, the claims of section 2.2,
`scope`, identity claims limited to the granted scope, verification against
the published keys, and a reference token when the client is not configured
for JWT), `AccessTokenFormatPolicyTests`, `TokenIssuancePolicyTests`,
`ClientEntitlementsTests.Issuance`.
