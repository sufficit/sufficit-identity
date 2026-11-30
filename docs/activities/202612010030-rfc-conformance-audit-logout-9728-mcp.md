# Conformance audit: logout, RFC 9728 and MCP authorization

Sixth round
([fifth](202611302330-rfc-conformance-audit-7591-8693.md)), same method.
Scope: [OpenID Connect logout](../rfc/SPEC-OIDC-LOGOUT.md),
[RFC 9728](../rfc/RFC-9728-PROTECTED-RESOURCE-METADATA.md) and
[MCP authorization](../rfc/SPEC-MCP-AUTHORIZATION.md). The RFC 9728 and MCP
probes were read-only requests against the maintainer's deployment, where
MCP clients are in use.

## Findings

| Where | Stated | Found | Outcome |
|---|---|---|---|
| RFC 9728 §2 with RFC 8414 §3.3 | `authorization_servers` names the server | It held the origin without a trailing slash; the server metadata publishes the issuer with one | **Fixed**: the issuer identifier itself |
| MCP document, RFC 6750 §3 | The 401 challenge carries `scope` | Only `resource_metadata` was sent | **Fixed**: `scope` is sent |
| RP-Initiated Logout §2 | Logout endpoint supports `GET` and `POST` | A relying party's `POST` got `400` whenever the user had a session; `POST` only worked as the confirmation step | **Fixed**: answered `303` to the confirmation page |
| RFC 9728 §3.3 | — | `resource` is the origin, not the MCP endpoint that sent the challenge; no path-inserted document | Recorded as a gap |
| RFC 9728 | — | A non-standard member and no CORS headers | Recorded |
| MCP document | "ID-JAG: no", "delegation without a user: no" | Both exist, off by default | Document corrected |

The logout change does not weaken the CSRF protection the `400` existed for:
nothing is signed out by a `POST` that lacks the confirmation page's
antiforgery token. Such a request now reaches the confirmation page, as a
link would.

## Matched and pinned

Logout started with `GET` reaches the confirmation page with the validated
post-logout target and `state` and without `id_token_hint`; an unregistered
post-logout redirect is refused. The back-channel `logout_token` was already
covered (`logout+jwt`, required claims, no `nonce`).

## Validation

Full suite: 2304 passed, 20 skipped, 0 failed.

## Not audited

- Front-channel logout rendering and back-channel delivery beyond the
  existing tests.
- The MCP tools themselves; only the authorization surface was probed.
- The other 15 documents graded B or C.
