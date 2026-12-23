# RFC 9126 — OAuth 2.0 Pushed Authorization Requests

| | |
|---|---|
| Role | Authorization Server |
| Coverage | **A — Complete** |
| Origin | OpenIddict, with an in-house FAPI policy and limits |
| Spec | https://www.rfc-editor.org/rfc/rfc9126 |

## Implementation

Endpoint `/connect/par`, registered in
`src/sts/OpenIddictServerConfiguration.cs#SetPushedAuthorizationEndpointUris`; with mTLS it gains the alias
`/connect/par/mtls`. Processing is handled by OpenIddict.

| Requirement | § | Status |
|---|---|---|
| `201` with an opaque `request_uri` and `expires_in` | 2.2 | Yes |
| Lifetime of `request_uri` | 2.2 | Configurable; **one hour when unset**, see [lifetime](#lifetime) |
| Client authentication at PAR | 2 | Yes: `401 invalid_client` without it |
| `request_uri` bound to the client that pushed it | 4 | Yes: another client gets `invalid_request` |
| `request_uri` rejected after consumption | 2.2, 7.3 | Yes, and the error is humanized in the browser |
| `require_pushed_authorization_requests` in discovery | 5 | Yes |
| Global PAR requirement | — | `Par:RequireForAllClients` |
| Per-client requirement under FAPI | — | Yes, `ValidateFapiAuthorizationRequest` |

## Lifetime

Two places write `RequestTokenLifetime`:

1. FAPI 2.0, when enabled, sets
   `Fapi2:PushedAuthorizationRequestLifetimeSeconds` — global, because
   OpenIddict has no per-client setting for it
   (`src/sts/Features/Fapi2ProtocolFeature.cs#PushedAuthorizationRequestLifetimeSeconds`).
2. `Par:RequestUriLifetimeSeconds`, if configured
   (`src/sts/OpenIddictServerConfiguration.cs#RequestUriLifetimeSeconds`).

When neither is set, OpenIddict's default applies: the `request_uri` lives
for one hour (`expires_in` 3600). RFC 9126 §2.2 leaves the lifetime to the
server and describes it as typically between 5 and 600 seconds, the range the
option itself documents. A deployment that wants that range sets
`Par:RequestUriLifetimeSeconds`; the default was left alone because the
`request_uri` has to outlive an interactive sign-in.

Since both write to the same property, order matters: the PAR configuration
is applied afterward and takes precedence. A FAPI deployment that also
configures `Par:RequestUriLifetimeSeconds` is overriding the profile's value.

`expires_in` is rounded up to the next second
(`src/sts/Tokens/RoundUpRequestUriLifetime.cs`): expiration dates are whole
seconds, and OpenIddict's nearest-second rounding could announce up to half a
second less than the real validity. A client that waits `expires_in` always
finds the `request_uri` expired.

## `request_uri` replay

Consuming an already-used `request_uri` raises an internal OpenIddict error
(ID2013) that, on a top-level navigation, would reach the user as raw
payload. The `RenderBrowserFriendlyAuthorizationError` handler
(`src/sts/ErrorPages/BrowserAuthorizationErrorPage.cs`, registered in
`src/sts/OpenIddictServerConfiguration.cs#RenderBrowserFriendlyAuthorizationError`) converts this into a
readable page, while preserving the payload for machine clients.

## Rate limit

A dedicated `par` bucket: 30 requests per minute per IP
(`src/sts/Options/RateLimitOptions.cs:48-50`), separate from the token
bucket.

## Tests

`Rfc9126PushedAuthorizationTests` (authentication, `201`, binding to the
client, single use, announced lifetime), `FapiJarmTests.Par`, `ParLoginRoundTripTests`,
`BrowserAuthorizationErrorTests`.
