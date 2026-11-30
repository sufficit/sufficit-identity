# Conformance audit of the level-A documents

Requested by the owner on 2026-11-30 after
[RFC 7009 turned out to be overstated](202611301730-revocation-and-protocol-endpoint-surfaces.md).
Scope: the nine documents graded A in [docs/rfc](../rfc/README.md), plus the
citations of all of them. Method: each stated behavior was sent to a test
server as a real request; what the server answered was compared with the
document.

## Behavior that did not match the documents

| Where | Stated | Found | Outcome |
|---|---|---|---|
| RFC 6750 §3, also stated in RFC 9728 and the MCP document | `403` carries `insufficient_scope` | `403` had a body and no `WWW-Authenticate` | **Fixed**: the header is sent, with the missing scope |
| RFC 8414 §2 | Metadata reflects what is wired up | `none` missing from the token and revocation authentication methods although public clients are accepted | **Fixed**: `none` is published |
| RFC 8628 §3.2 | `interval` is returned | Not returned | Document corrected; optional for the server |
| RFC 8628 §3.5 | `slow_down` on aggressive polling | Never sent | Document corrected; optional for the server |
| RFC 9126 §2.2 | "Short lifetime" | One hour when not configured | Document corrected; default kept |
| RFC 6749 §4.1.2.1 | Errors per the section | Request-validation errors are shown by the server, not redirected | Recorded as a deviation |
| RFC 9068 §2.1 | `typ: at+jwt` cited a file that no longer exists | Header is correct | Test added |

Matched and now pinned by a test where none existed: RFC 9207 (`iss` on
success and on error), RFC 7636 (`plain` and a missing challenge refused),
RFC 6750 (header, form body, query string, bare and `invalid_token`
challenges), RFC 9126 (authentication, `201`, binding to the client, single
use), RFC 8414 and OpenID Connect Discovery (required members and issuer).

## Citations

- 48 citations pointed at lines that moved when the server configuration was
  split into feature files; 17 of them at a file or line that no longer
  exists. All were rewritten as `path#anchor`.
- `RfcCitationTests` now fails the build when a cited file, anchor or line
  stops existing, for full paths and for bare file names.
- Not covered: 34 shorthand references of the form `` `:12-20` `` that rely
  on a file named earlier in the same paragraph. They cannot be checked
  mechanically and were not reviewed.

## Changes in the server

- `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."` on the
  `403` of the management policy, with `resource_metadata` on the MCP
  endpoint; `error="insufficient_user_authentication"` (RFC 9470 §3) when
  the second factor is missing.
- `none` in `token_endpoint_auth_methods_supported` and
  `revocation_endpoint_auth_methods_supported`.

## Validation

Full suite: 2231 passed, 20 skipped, 0 failed.

## Delivery

- Commits `ca8c25e6` and `c9ecfe2f` on `main`.
- 2026-11-30: release `c9ecfe2f` deployed to apoint-apps, castrum-apps and
  eveo-apps, one node at a time, from a clean `git archive` build. No
  migration and no lock file change in the range from `d4be0d7a`. Each node
  after its swap: service active, `/health/ready`, `/account/login` and
  discovery 200, no unreadable file under `wwwroot`, per-node settings kept,
  no `fail:` or `crit:` line in the journal.
- Public metadata now lists `none` for the token and revocation endpoints and
  not for introspection. Login page opened in headless Chrome without console
  errors.
- Not exercised in production: the `403` challenge, which needs a valid token
  without the management scope. It is covered by
  `ManagementAuthorizationResponseTests`.

## Not audited

- The 27 documents graded B or C. Their stated gaps were not re-derived and
  their stated behavior was not probed.
- Behavior under mTLS, DPoP, JAR, JARM and FAPI configurations: the probes
  ran with the default configuration only.
- The OpenID Foundation conformance suite was not run for this audit.
