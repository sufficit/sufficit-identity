# RFC 8252 — OAuth 2.0 for Native Apps

| | |
|---|---|
| Role | Authorization Server |
| Coverage | **B — Substantial** |
| Origin | In-house (URI policy and return tickets) |
| Spec | https://www.rfc-editor.org/rfc/rfc8252 |

## Implementation

`src/management/Clients/ClientUriPolicy.cs` enforces the BCP's rules on the
registration of any client:

| Rule | § | Where |
|---|---|---|
| `https` required, except for loopback | 7.3 | `ClientUriPolicy.cs:69` |
| Private-use scheme (`com.example.app:/oauth`) accepted | 7.1 | `ClientUriPolicy.cs:85` |
| Literal redirect comparison, no normalization | 8.1 | `ClientUriPolicy.cs:86` |
| Any port on a loopback IP redirect (`127.0.0.1`, `[::1]`) | 7.3 | Yes: host, path and query must equal a registered URI; the port is free (`src/sts/LoopbackRedirectUri.cs#MatchesIgnoringPort`) |
| `localhost` | 8.3 | Exact match only, port included: the section discourages the name |
| Fragment forbidden in redirect | — | Yes |
| PKCE required | 8.1 | Yes, see [RFC-7636-PKCE.md](RFC-7636-PKCE.md) |

## Return path for native applications

Beyond the standard redirect, there is a dedicated mechanism for the case
where the system browser needs to hand control back to the app: a **ticket
protected by Data Protection** instead of carrying the return URI in the
query string.

| Component | Role |
|---|---|
| `src/sts/DataProtectionNativeReturnUriTicketService.cs` | Creates and resolves the opaque ticket. |
| `src/sts/OpenIddictClientNativeReturnUriResolver.cs` | Resolves the registered URI from the ticket. |
| `src/sts/DataProtectionDeviceCloseFallbackTicketService.cs` | Same pattern for closing out the device flow. |

The benefit is that the return URI never travels as a browser-manipulable
parameter, which removes that particular class of open redirect.

## Gaps

- There is no App Links / Universal Links verification (`assetlinks.json` /
  `apple-app-site-association` association); a private-use scheme registered
  by another app on the device remains an operating-system-level risk, not
  mitigable at the AS.

## Tests

`Rfc8252NativeAppsTests` (a registered loopback redirect on another port is
accepted and its code redeemed; another path, query, loopback address,
scheme or the name `localhost` on another port is refused),
`NativeReturnUriPolicyTests`, `DeviceBrowserLaunchTests`,
`DeviceFlowCloseFallbackTests`, `LocalUrlValidatorTests`.

## Correction: the loopback port was not free

Until 2026-11-30 this document said a variable port on loopback was accepted.
It was not: OpenIddict compares the whole redirect URI as a string, so a
native application bound to an ephemeral port was refused unless that exact
port had been registered. Section 7.3 says the server "MUST allow any port to
be specified at the time of the request for loopback IP redirect URIs". The
application manager now applies that one relaxation after the exact
comparison fails
(`src/sts/SufficitOpenIddictApplicationManager.RedirectUris.cs#ValidateRedirectUriAsync`).
