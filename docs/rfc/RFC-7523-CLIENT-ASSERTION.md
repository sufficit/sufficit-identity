# RFC 7521 / RFC 7523 — JWT client assertions (`private_key_jwt`)

| | |
|---|---|
| Role | Authorization Server |
| Coverage | **B — Substantial** |
| Origin | OpenIddict, with an in-house client JWKS policy |
| Spec | https://www.rfc-editor.org/rfc/rfc7523 |

## Implementation

`private_key_jwt` is enabled **unconditionally** by OpenIddict; there is no
flag to turn it off (note in `src/sts/OpenIddictServerConfiguration.cs#private_key_jwt`).
The client authenticates at the token endpoint by presenting
`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`
and a JWT signed with a key whose public counterpart is registered.

Registration of these keys is in-house: `src/management/Clients/ClientJwksPolicy.cs`
validates both the inline JWKS and the `jwks_uri`.

| Rule enforced | Where |
|---|---|
| `jwks_uri` must be absolute HTTPS, public, without user-info or fragment | `ClientJwksPolicy.cs:37-50` |
| Only public `RSA` or `EC` keys | `ClientJwksPolicy.cs:135-140` |
| `kid` required and unique within the set | `ClientJwksPolicy.cs:144-149` |
| Limit on the number of keys | `ClientJwksPolicy.cs:23` |
| Remote fetch of `jwks_uri` goes through the anti-SSRF guard | `src/sts/SafeHttpHandlerFactory.cs` |

## Where it's required

- **FAPI 2.0**: the client must authenticate with `private_key_jwt` **or** mTLS;
  a shared secret is rejected
  (`src/sts/Fapi/Fapi2Handlers.cs:151` and `:226`).
- Other confidential clients can use `client_secret_basic` or
  `client_secret_post`, with the secret stored only as a hash — see
  [RFC-6749-OAUTH2-CORE.md](RFC-6749-OAUTH2-CORE.md).

## Inherited security fix

OpenIddict 7.7 fixed `aud` validation in client assertions
(GHSA-925x-4h4v-2792) and started accepting `aud` as a JSON array. The repository
uses OpenIddict 7.10.1 (`Directory.Packages.props`), which includes the fix.

## What an assertion must satisfy

| Rule | § | Answer when broken |
|---|---|---|
| Signed with a key of the client's registered set, asymmetric algorithm | 3 (item 9), RFC 8725 §3.1 | `401 invalid_client`: `alg: none`, an HMAC keyed with the public key and another key under the same `kid` are all refused |
| `iss` and `sub` are the client | 3 (items 1, 2) | `invalid_client` |
| `aud` names this server | 3 (item 3) | `invalid_client` |
| `exp` present and not passed | 3 (item 4) | `400 invalid_request` when missing, `401 invalid_client` when passed |
| `nbf` not ahead | 3 (item 5) | `invalid_client` |

## Replay and lifetime

Two optional protections of section 3 are **not** applied:

- **`jti` is not remembered** (item 7, "MAY"). The same assertion is accepted
  again and again until it expires.
- **`exp` has no ceiling** (item 4, "MAY reject ... unreasonably far in the
  future"). An assertion valid for a day is accepted.

Together they mean that an assertion captured in transit or in a log works
for as long as its issuer chose. RFC 7523 allows that. OpenID Connect Core §9
is stricter for `private_key_jwt`: such tokens "MUST only be used once",
which a server can only enforce by remembering `jti`.

Neither is enforced because both can break a correct client: several client
libraries cache one assertion and present it for its whole lifetime, and
nothing here records how long the assertions of existing clients live.
Enforcing them is a decision for the deployment, per client or behind a
setting, after measuring what the clients send.

### Measurement

Every accepted assertion is measured and none is refused
(`src/sts/ClientAuthentication/ObserveClientAssertionUse.cs#ObserveClientAssertionUse`):

- the counter `identity.security.policy.decisions` receives
  `policy=client_assertion`, `mode=observe` and the reason
  `client_assertion_reused`, `client_assertion_long_lived` (more than five
  minutes between `iat` and `exp`) or `allowed`;
- a warning is logged once per client, reason and hour, with the client and
  the lifetime in seconds.

Identifiers are remembered in the distributed cache until the assertion
expires, for at most 24 hours. The lookup has a budget of half a second; a
cache failure or a slow cache is ignored.

## Gaps

- The `urn:ietf:params:oauth:grant-type:jwt-bearer` grant (RFC 7523 §2.1,
  *authorization* by assertion, not authentication) exists only as the
  redemption half of the identity assertion grant and is off by default; see
  [SPEC-OAUTH-ID-JAG.md](SPEC-OAUTH-ID-JAG.md). This document used to say it
  was not implemented.
- No replay protection and no lifetime ceiling for client assertions; see
  [replay and lifetime](#replay-and-lifetime).
- There's no assisted rotation of the client's JWKS; the operator swaps the document.

## Tests

`ClientAssertionObservationTests` (reuse and a long lifetime are recorded and
the token is still issued), `StandardClientAssertionTests` (accepted types, every row of
[what an assertion must satisfy](#what-an-assertion-must-satisfy), and the
repeated use described above), `ClientsControllerTests.Credentials`,
`ClientDefinitionPolicyTests`,
`FapiJarmTests`, `JarRequestObjectTests` (reuses key resolution).
