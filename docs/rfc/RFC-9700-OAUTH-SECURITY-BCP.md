# RFC 9700 — OAuth 2.0 Security Best Current Practice

| | |
|---|---|
| Role | Authorization Server |
| Coverage | **B — Substantial** |
| Origin | Mixed — this is a cross-cutting document, not a feature |
| Spec | https://www.rfc-editor.org/rfc/rfc9700 |

This document does not describe an endpoint; it audits the repository
against the BCP's recommendations. It is the conformance summary an external
reviewer asks for first.

## Main recommendations

| Recommendation | § | Status | Where |
|---|---|---|---|
| Do not use the implicit grant | 2.1.2 | **Met**: only `code` is a response type; `token`, `id_token` and the hybrid combinations are refused | `src/sts/OpenIddictServerConfiguration.cs#AllowAuthorizationCodeFlow` |
| Do not use Resource Owner Password Credentials | 2.4 | **Met by default**: `unsupported_grant_type` and absent from the metadata unless `LegacyGrants:Password` is set | `src/sts/OpenIddictServerConfiguration.cs#AllowPasswordFlow` |
| PKCE for all code clients | 2.1.1 | **Met** | [RFC-7636-PKCE.md](RFC-7636-PKCE.md) |
| PKCE downgrade: a verifier for a code requested without a challenge | 4.8.2 | **Met**: `invalid_request`, where PKCE is optional | OpenIddict |
| Authorization code used once; replay revokes what it issued | 2.1.1, RFC 6749 §4.1.2 | **Met** | OpenIddict |
| Code bound to its client and redirect URI | 2.1.1 | Met | OpenIddict |
| Exact `redirect_uri` comparison | 2.1, 4.1.3 | Met: a trailing slash, an extra path or query, a fragment, another scheme or another letter case are all refused, on the server's own page | `src/management/Clients/ClientUriPolicy.cs` |
| Refresh token rotation or client binding | 4.14 | **Met**, single-use rotation with reuse detection | `src/sts/OpenIddictServerConfiguration.cs#Do NOT disable rotation` |
| `iss` in the authorization response (anti mix-up) | 4.4 | Met | [RFC-9207-ISSUER-IDENTIFICATION.md](RFC-9207-ISSUER-IDENTIFICATION.md) |
| Sender-constrained tokens | 4.10 | Met, DPoP and mTLS | [RFC-9449-DPOP.md](RFC-9449-DPOP.md), [RFC-8705-MUTUAL-TLS.md](RFC-8705-MUTUAL-TLS.md) |
| Restrict token audience | 4.9 | Met | [RFC-8707-RESOURCE-INDICATORS.md](RFC-8707-RESOURCE-INDICATORS.md) |
| No credentials in query string | 4.3 | Met: the token endpoint refuses `GET`, UserInfo refuses `access_token` in the query, token responses are `no-store` | [RFC-6750-BEARER-TOKEN.md](RFC-6750-BEARER-TOKEN.md) |
| CSRF protection on interactive steps | 4.7 | Met, antiforgery validated server-side at consent, logout and device | `src/sts/Controllers/AuthorizationController.cs#IAntiforgery.ValidateRequestAs` |
| Clickjacking countermeasure | 4.16 | Met: `X-Frame-Options: DENY` and a `frame-ancestors` policy; no CORS on the authorization endpoint | `src/sts/SecurityHeadersMiddlewareExtensions.cs` |
| Limit code lifetime | 2.1.1 | Met with OpenIddict's default; shortened to at most 60 seconds under FAPI | `src/sts/Features/Fapi2ProtocolFeature.cs#SetAuthorizationCodeLifetime` |
| Strong client authentication | 4.13 | Available: `private_key_jwt` and mTLS; mandatory under FAPI | [RFC-7523-CLIENT-ASSERTION.md](RFC-7523-CLIENT-ASSERTION.md) |
| Client secrets not stored in cleartext | — | Met, `PasswordHasher` V3 | `src/core/Services/ClientCredentialSecretHasher.cs:24-27` |

## Additional mitigations, beyond the BCP

| Control | Where |
|---|---|
| Posture check that refuses to start in production with an unacknowledged finding | `src/sts/Security/ProductionPostureCheck.cs` |
| Rate limiting per endpoint group, with a separate bucket for introspection, PAR, device-info and administration | `src/server/IdentityRateLimitPolicy.cs` |
| Anti-SSRF guard on every outbound HTTP call (remote JWKS, CIMD, HIBP, SSF push) | `src/sts/SafeHttpHandlerFactory.cs` |
| Account lockout and a 12-character password policy | `src/sts/Options/AccountPolicyOptions.cs:14-48` |
| Breached password check (HIBP, k-anonymity) | `src/sts/BreachedPasswordValidator.cs` |
| Server-side sessions, revocable per device | `src/sts/OidcUserSessionTicketStore.cs` |
| Cascading revocation on credential change | `src/sts/CredentialMutationSecurityCoordinator.cs:114-155` |

## Known attention points

| Item | Risk | Note |
|---|---|---|
| Empty `Sufficit:Identity:Issuer` | `iss` follows the `Host` header | Always configure it |
| `RateLimit:FailOnUntrustedProxy = false` | Without trusted proxies, the per-IP limit collapses into a single bucket | Enable in production |
| `Password:RejectBreached = false` | HIBP disabled by default, and fails open | Enable in production |
| Password grant with timing enumeration | The hash is only computed when the user exists | Grant disabled by default |
| External identity linking without `email_verified` | Fixed: no account is created or bound until control of the address is proven | See [ARCHITECTURE-EXTERNAL-IDENTITY-LINKING.md](../architecture/ARCHITECTURE-EXTERNAL-IDENTITY-LINKING.md) |

The remaining items are detailed, with scenario and fix, in the most recent
independent evaluation under `docs/evaluations/`.

## Tests

`Rfc9700SecurityBcpTests` sends each of the following as a real request:
redirect URI variants, token-returning response types, code replay and
binding, `GET` on the token endpoint, the password grant under the default
configuration, the PKCE downgrade where PKCE is optional, and the framing and
CORS headers of the authorization endpoint. Rotation and reuse detection are
in `RefreshTokenTests`; antiforgery in `AuthorizationCodeFlowTests`.

Audited on 2026-11-30: every row above matched the server. Four citations
pointed at lines that had moved and were rewritten as anchors; two section
numbers were corrected (clickjacking is 4.16, code lifetime 2.1.1).
