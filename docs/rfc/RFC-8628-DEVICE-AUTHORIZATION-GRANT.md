# RFC 8628 — OAuth 2.0 Device Authorization Grant

| | |
|---|---|
| Role | Authorization Server |
| Coverage | **A — Complete** |
| Origin | OpenIddict with an in-house verification controller |
| Spec | https://www.rfc-editor.org/rfc/rfc8628 |

## Endpoints

| Role | Path | Registration |
|---|---|---|
| Device authorization (§3.1) | `/connect/deviceauthorization` | `src/sts/OpenIddictServerConfiguration.cs#SetDeviceAuthorizationEndpointUris` |
| End-user verification (§3.3) | `/connect/device` | `src/sts/OpenIddictServerConfiguration.cs#SetEndUserVerificationEndpointUris` |
| Token, `grant_type=device_code` | `/connect/token` | `DeviceCodeGrantHandler` |

`src/sts/Controllers/DeviceController.cs` serves the verification page
(`GET /connect/device`, `:150`) and processes the approval
(`POST /connect/device`, `:289`) with server-side antiforgery validation.

## Device code reuse

A `device_code` is single-use. When OpenIddict detects reuse, it returns
`invalid_grant` and revokes the associated authorization and its tokens.
This also applies when two polls race after approval. One request can
receive tokens that are already unusable by the time the client calls
`/connect/userinfo` or tries to refresh them. If the revocation lands while
those tokens are still being stored, both requests receive `invalid_grant`
(`src/sts/Tokens/RejectRevokedGrantDuringIssuance.cs`).

Keep only one poll in flight and stop polling on success. After
`invalid_grant`, start a new device authorization flow.

## Anonymous information endpoint

`GET /connect/device/info` (`DeviceController.cs:231-234`) returns client
data for the confirmation screen based on the `user_code`. Because it is
anonymous and enumerable, it has **its own rate-limit bucket**: 12 requests
per minute per IP (`src/sts/Options/RateLimitOptions.cs:57-59`), separate
from the others so that an enumeration attempt cannot drain the credential
quota.

## Requirements

| Requirement | § | Status |
|---|---|---|
| `device_code`, `user_code`, `verification_uri`, `expires_in` | 3.2 | Yes (OpenIddict), plus `verification_uri_complete` |
| `interval` | 3.2 | Not sent. It is optional; the client applies the default of 5 seconds |
| `authorization_pending` while not approved | 3.5 | Yes, `DeviceCodeGrantHandler` |
| `slow_down` on aggressive polling | 3.5 | Not sent. The token endpoint's rate limit bounds polling instead |
| Unknown `device_code` | 3.5 | `invalid_grant` |
| `expired_token` and `access_denied` | 3.5 | Yes |
| `user_code` with adequate entropy | 5.1 | Yes (OpenIddict) |
| Brute-force attempt limit on `user_code` | 5.2 | Yes, via the `interactive` bucket and the `device/info` bucket |
| User status revalidated at issuance | — | Yes: `CanSignInAsync` and claims rebuilt from current state |

## Closing out in the browser

After approval, the browser needs to close or return control to the app.
This uses a protected ticket instead of a query-string URI
(`DataProtectionDeviceCloseFallbackTicketService`,
`DeviceFlowCloseReportController`), the same pattern as
[RFC-8252-NATIVE-APPS.md](RFC-8252-NATIVE-APPS.md).

## Tests

`Rfc8628DeviceAuthorizationTests` (response members, repeated polling, unknown
code), `DeviceFlowTests`, `DeviceFlowCloseFallbackTests`, `DeviceFlowCloseReportTests`,
`DeviceBrowserLaunchTests`.

## Correction: `interval` and `slow_down`

Until 2026-11-30 this document listed `interval` in the response and
`slow_down` on aggressive polling as implemented. Neither is sent. Both are
optional for the server, so the level stays A, but a client must not expect
them: it polls at the 5-second default and is throttled by the rate limiter
with `429`, not by `slow_down`.
