# RFC 7591 — OAuth 2.0 Dynamic Client Registration

| | |
|---|---|
| Role | Authorization Server |
| Coverage | **C — Partial** |
| Origin | In-house — OpenIddict does not implement DCR |
| Spec | https://www.rfc-editor.org/rfc/rfc7591 |

## Implementation

`POST /connect/register`, in `src/sts/Controllers/RegistrationController.cs`.
Off by default (`Sufficit:Identity:Mcp:Dcr:Enabled = false`). When off, it
responds `404` instead of `403`, so as not to reveal the endpoint's existence.

The endpoint is announced in the discovery document only when enabled
(`registration_endpoint`, `src/sts/OpenIddictServerConfiguration.Discovery.cs`).

## Three gates

1. **Enablement** (`Dcr.Enabled`).
2. **Initial access token** (`RequireInitialAccessToken`, default `true`). Tokens
   are issued by an operator, one per registrant, through the management API:

   | Method | Path | Capability |
   |---|---|---|
   | `GET` | `api/registration-tokens` | `identity.clients.read` |
   | `POST` | `api/registration-tokens` (`label`, `lifetimeHours` 1–720, default 24; `singleUse`, default `true`; optional `allowedGrantTypes` and `allowedScopes`) | `identity.clients.create` |
   | `DELETE` | `api/registration-tokens/{id}` | `identity.clients.create` |

   The management console offers the same operations on **Applications ›
   Registrations** (`/clients/registrations`), with a one-time reveal and copy of
   the issued value. The token value (`dcr_iat_…`) is returned only by the `POST`. The database
   (`dcrinitialaccesstokens`) keeps its SHA-256 hash, a short hint, the issuing
   operator, expiry, usage count and revocation. Issuance and revocation are
   written to the management audit. An unknown, expired, revoked or used token
   gets `401` with `WWW-Authenticate: Bearer error="invalid_token"`.

   A token may narrow what a registration made with it can request:
   `allowedGrantTypes` and `allowedScopes` (up to 20 identifiers each) are
   checked after the server-wide `AllowedGrantTypes` and `AllowedScopes`, so the
   effective limit is the intersection. A request outside the token's lists gets
   `invalid_client_metadata`.

   The token is consumed only after the client metadata validated, so a rejected
   request does not burn a single-use token, and consumption is an atomic
   conditional update: of two concurrent registrations with one single-use token,
   one succeeds.
3. **Anonymous profile** (when `RequireInitialAccessToken=false`): public
   client only, no secret, restricted to `AnonymousGrantTypes` and `AnonymousScopes`.

The shared static token (`Sufficit:Identity:Mcp:Dcr:InitialAccessToken`, secret
`identity/dcr/initial-access-token`) is retired. Startup fails while it is still
configured.

## Request and response on the wire

The request body is JSON with the metadata names of section 2
(`src/sts/Controllers/RegistrationController.cs#redirect_uris`):

| Member | Handling |
|---|---|
| `redirect_uris` | Required for the `authorization_code` grant |
| `grant_types` | Defaults to `["authorization_code"]` when omitted, as the section says |
| `response_types` | Only `code`; anything else is `invalid_client_metadata` |
| `scope` | A string of space-separated values (`src/sts/Controllers/SpaceDelimitedScopeConverter.cs#SpaceDelimitedScopeConverter`); an array is also read |
| `token_endpoint_auth_method`, `client_name`, `jwks_uri` | Applied |
| Any other member (`logo_uri`, `contacts`, `software_statement`, ...) | Ignored |

The `201` response returns what was registered, defaults included
(section 3.2.1): `client_id`, `client_id_issued_at`, `client_name`,
`token_endpoint_auth_method`, `grant_types`, `response_types`,
`redirect_uris`, `scope`, and `jwks_uri` when given. A confidential client
also receives `client_secret` and `client_secret_expires_at`, which is `0`
because the secret does not expire
(`src/sts/Controllers/RegistrationController.cs#client_secret_expires_at`).

A refusal is `400` with `error` set to `invalid_redirect_uri` or
`invalid_client_metadata` (section 3.2.2), an `error_description`, and the
validator's own code in `reason_code`
(`src/sts/Controllers/RegistrationController.cs#reason_code`). A body that is
not valid JSON is answered by the framework with a Problem Details document
instead, which is not the shape of the section.

## What's validated at registration

| Item | Rule |
|---|---|
| `redirect_uris` | `https` except loopback, without fragment — `ClientUriPolicy` |
| `grant_types` | Only those on the allow-list; `password` and `implicit` rejected |
| `scope` | Reserved scopes (`identity.management`, `scim`) blocked |
| `token_endpoint_auth_method` | `none`, `client_secret_basic`, `client_secret_post` |
| `jwks_uri` | Public HTTPS, validated against SSRF |
| `client_id` supplied by the caller | Rejected unless `AllowCallerSuppliedClientIds` |
| `client_secret` supplied by the caller | Rejected unless `AllowCallerSuppliedSecrets` |

Every client is born with `ConsentType=Explicit` and, if it uses `authorization_code`,
with PKCE required.

## Provenance

Registration records markers in the application's properties — origin, date,
whether it was anonymous, IP, user-agent and the identifier of the initial access
token that authorized it (`DynamicClientRegistrationProperties`), so every
self-registered client traces back to the operator who issued the token.

## Rate limiting

Its own bucket, `client-registration`
(`src/server/IdentityRateLimitPolicy.cs`, method `GetCredentialGroup`).

## Gaps

- **No RFC 7592**: there is no `registration_access_token` nor an endpoint for
  reading/updating/deleting a registered client. The post-registration lifecycle
  is only through the management plane.
- `software_statement` (§2.3) is not accepted.
- The MCP authorization specification **deprecates** DCR in favor of CIMD — see
  [SPEC-OAUTH-CIMD.md](SPEC-OAUTH-CIMD.md).

## Correction: the standard names were not read

Until 2026-11-30 the request was bound with the framework's default naming,
so the endpoint read `redirectUris`, `grantTypes`, `clientName` and a `scopes`
array, and ignored `redirect_uris`, `grant_types`, `client_name` and `scope`.
A client following RFC 7591 received `201` for a registration with no
redirect URI and no permission, and was then refused at the authorization
endpoint. The tests did not see it because they built the request from the
server's own type, which serialized with the same wrong names.

Fixed together with what that hid: the default grant, the requirement of a
redirect URI, the registered metadata in the response,
`client_secret_expires_at`, and the error code of a refused redirect URI
(it was the validator's internal `redirect_uri_invalid`). The camelCase names
are no longer read; no caller of them was found.

## Tests

`Rfc7591DynamicRegistrationTests` sends literal JSON with the standard names:
a registration that can start a sign-in, the default grant, and each error
code. `DcrTests` (in `McpTests.cs`), `RegistrationTokenManagementTests`,
`ProvisioningControllerTests`, `ClientDefinitionPolicyTests`, `IdentityMcpTests`.
