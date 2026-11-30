# Conformance audit: RFC 9700 and OpenID Connect Core

Second round of the audit started in
[the level-A documents](202611301900-rfc-conformance-audit-level-a.md), with
the same method: each stated behavior sent to a test server as a real
request. Scope: the two level-B documents that state the most,
[RFC 9700](../rfc/RFC-9700-OAUTH-SECURITY-BCP.md) and
[OpenID Connect Core](../rfc/SPEC-OIDC-CORE.md).

## RFC 9700

Every recommendation the document lists as met matched the server: exact
redirect URI comparison (seven variants refused), no token-returning response
type, authorization codes single-use with replay revoking the issued token and
bound to client and redirect URI, no `GET` on the token endpoint, the password
grant off by default, the PKCE downgrade refused where PKCE is optional, no
framing and no CORS on the authorization endpoint, `no-store` token responses.

Nothing to fix in the server. In the document: four citations rewritten as
anchors, two section numbers corrected, three rows added for behavior that
was true but unstated.

## OpenID Connect Core

| Where | Stated | Found | Outcome |
|---|---|---|---|
| §5.3 | UserInfo supports `POST` | A `POST` with only the Authorization header got `400`: OpenIddict requires a Content-Type on every `POST` | **Fixed**: a bodiless `POST` is accepted |
| Gaps table | `acr_values` not requestable | It is: a known class above the session's starts the sign-in ceremony | Document corrected |
| `id_token` table | `email_verified` with the `email` scope | Only `email` is in the `id_token`; UserInfo answers `email_verified` | Document corrected |
| `id_token` table | `amr` always present | Present only when the session recorded the methods | Document corrected |

Matched and now pinned: required `id_token` claims, `nonce`, `azp`,
`at_hash`, the published signing key without private material, `sub` equal
in the `id_token` and UserInfo, a refreshed `id_token` naming the same subject
and session, no `id_token` without `openid`, unknown and optional parameters
ignored, `max_age` producing `auth_time`, `POST` to the authorization
endpoint and `form_post`.

## Change in the server

`AcceptBodilessUserInfoPost` gives a `POST` to UserInfo that has no body and
no Content-Type the form media type before OpenIddict extracts it. A `POST`
with a body in another media type is still refused.

## Validation

Full suite: 2253 passed, 20 skipped, 0 failed.

## Delivery

- Commit `851906f6` on `main`.
- 2026-11-30: release `851906f6` deployed to apoint-apps, castrum-apps and
  eveo-apps, one node at a time, from a clean `git archive` build. No
  migration and no lock file change in the range from `c9ecfe2f`. Each node
  after its swap: service active, `/health/ready`, `/account/login` and
  discovery 200, no unreadable file under `wwwroot`, per-node settings kept,
  no `fail:` or `crit:` line in the journal.
- Production check after the deploy: `POST /connect/userinfo` with
  `Content-Length: 0`, no Content-Type and an invalid bearer token answers
  `401` with `error="invalid_token"`, so the request reaches token
  validation. The same request was **not** measured in production before the
  deploy; the `400` it used to get is shown only by the test suite. A valid
  token over a bodiless `POST` was exercised only in the test suite.
- Correction to an earlier version of this record: it compared a `400`
  taken before the deploy with a `401` after it. The `400` came from a
  request sent without any Content-Length, which the proxy of one node
  refuses before the application sees it, before and after the deploy alike.
  That request is unusual (HTTP clients send `Content-Length: 0` for an empty
  `POST`) and says nothing about this change.
- Login page opened in headless Chrome without console errors.

## Not audited

- The other 25 documents graded B or C.
- `amr` in the `id_token` after a real sign-in: the test host signs the user
  in without recording methods, so the row was corrected from reading the
  code and one production token, not from a test.
- Consent, `prompt` and `max_age=0` beyond what the existing tests cover.

## Observation outside the scope

The reverse proxy in front of one of the three nodes answers `400` to a
`POST` that has neither Content-Length nor Transfer-Encoding; the other two
pass it on. The three proxy configurations differ in more than that. Not
changed here.
