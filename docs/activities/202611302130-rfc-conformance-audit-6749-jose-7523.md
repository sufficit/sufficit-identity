# Conformance audit: RFC 6749, JWT/JOSE and RFC 7523

Third round of the audit
([first](202611301900-rfc-conformance-audit-level-a.md),
[second](202611302030-rfc-conformance-audit-9700-oidc-core.md)), same
method. Scope: [RFC 6749](../rfc/RFC-6749-OAUTH2-CORE.md),
[JWT and JOSE](../rfc/RFC-7519-JWT-AND-JOSE.md) and
[RFC 7523](../rfc/RFC-7523-CLIENT-ASSERTION.md).

## Result

No required behavior was missing, so nothing changed in the server. The
round changed documents and added tests.

## One finding that needs a decision

A client assertion (`private_key_jwt`) is accepted any number of times until
it expires, and its expiry has no ceiling: an assertion valid for a day is
accepted. RFC 7523 §3 makes both protections optional; OpenID Connect Core §9
says such tokens "MUST only be used once". A captured assertion therefore
works for as long as its issuer chose.

Not changed, because both protections can break a correct client: some
libraries reuse one assertion for its whole lifetime, and nothing records how
long the assertions of the existing clients live. The behavior is now stated
in the document and pinned by a test that says so.

## Documents corrected

| Document | Was | Is |
|---|---|---|
| RFC 6749 | "No run of the conformance suite is automated" | The suite runs nightly |
| RFC 6749 | Citation for the legacy grants pointed at the reference token setting (introduced in the first round) | Points at the password grant |
| RFC 6749 | Silent about two error codes | `invalid_request` for a scope the client may not ask, `invalid_grant` for a refresh that widens scope, where §5.2 names `invalid_scope` |
| RFC 6749 | Silent | `redirect_uri` is required even with one registered |
| JWT/JOSE | "`at+jwt` is not stamped" | Removed; pinned in the first round |
| RFC 7523 | "The jwt-bearer grant is not enabled" | It exists as the redemption half of the identity assertion grant, off by default |
| RFC 7523 | OpenIddict 7.7 | 7.8.0 |

## Pinned by new tests

- `Rfc6749CoreTests`: secret in the body or in the header but not both, `401`
  with a challenge, error codes, repeated and unknown parameters, `state`
  returned untouched, required authorization parameters, refresh token bound
  to its client and unable to widen scope, no refresh token for
  `client_credentials`.
- `Rfc7519JoseTests`: an `id_token` verifies against the published key set
  with the advertised algorithms; an unsigned or altered copy does not; no
  published key carries private material.
- `StandardClientAssertionTests`: an expired assertion, one without `exp`,
  `alg: none`, an HMAC keyed with the public key and another key under the
  same `kid` are refused.

## Validation

Full suite: 2270 passed, 20 skipped, 0 failed.

## Delivery

Documents and tests only: no file of the server changed, so there is nothing
to deploy. The three nodes stay on release `851906f6`.

## Not audited

- The other 22 documents graded B or C.
- `client_secret_jwt`, `tls_client_auth` and the `jwks_uri` fetch path of
  client assertions (only an inline key set was used).
- Signing with `PS256` and `ES256`: the test host signs with `RS256`.
