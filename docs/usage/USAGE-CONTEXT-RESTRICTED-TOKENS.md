# Context-restricted tokens

A service that holds entitlements for many contexts can ask for a token that reaches only one of
them, for example to hand an AI agent serving one customer a token it cannot use on another.

Add `entitlement_context=<context id>` to the token request, `entitlement_keys=<key> <key>` (space
separated, like `scope`) to keep only some entitlement keys, or both. A token for one customer that
can only read, for example, asks for that customer and the read key only. They work with:

- `client_credentials` (plain clients and clients bound to a system user);
- token exchange (`urn:ietf:params:oauth:grant-type:token-exchange`).

```http
POST /connect/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=example-reader&client_secret=...&scope=...&entitlement_context=6f1c...&entitlement_keys=library.read
```

## What the token keeps

- Entitlements (`entitlements` and the legacy `directive`) whose context is **exactly** the requested
  id (when `entitlement_context` is sent) and whose key is listed (when `entitlement_keys` is sent;
  case-insensitive). With keys only, every context of those keys stays, global included. Values
  packed as a JSON array are filtered element by element.
- Every other claim (subject, name, scopes, resources, `act`).

## What is removed

- With a context: entitlements of every other context, and global entitlements (empty context
  `000…0`), which a resource server reads as "every context".
- With keys: entitlements of every other key.
- With either: every role claim (`role`, the Microsoft role URI, `roles`): roles are not tied to a context.

The restriction can only narrow existing grants. A context without grants yields a valid token
with no entitlements. The context parameter is optional. A malformed, repeated or empty
(`000…0`) context, or an invalid key list (empty, more than 32 distinct keys, or a key
containing `:` or exceeding 64 characters), is refused with `invalid_request`.

## Auditing key filters

For each successful access token issuance with an explicit `entitlement_keys` filter,
the `Sufficit.Identity.STS.Grants.EntitlementKeyAudit` category writes one
`Information` event. This covers `client_credentials` (including bound system users)
and token exchange. Requests without a key filter and rejected requests do not emit this event.

| Field | Meaning |
| --- | --- |
| `client_id` | OAuth client that requested the token |
| `grant_type` | OAuth grant used for issuance |
| `requested_keys` | Distinct requested names, compared case-insensitively |
| `granted_keys` | Requested names present in the final access token |
| `unmatched_keys` | Requested names absent from that token |

For example, a request for `library.read library.edit` can succeed with only
`library.read` in the token. The event then lists `library.edit` in `unmatched_keys`.
Check the request spelling, context, grants and token release policy before drawing
conclusions about an absent key. The event does not identify the cause of its absence.

The event excludes credentials, tokens, subjects, context IDs, complete claim values
and unrelated grants. Treat client IDs and permission names as operational data and
restrict log access accordingly. To disable these events, set the category to `Warning`.

## Narrowing global grants (opt-in per client)

By default a global grant (`key:000…0`) is dropped from a context-restricted token. A client whose
registration carries `"identity:client:entitlement-narrow-global": true` gets it narrowed instead:
`library.read:000…0` with `entitlement_context=<A>` becomes `library.read:<A>`. A global grant
already covers every context, so this is still attenuation. It applies to `client_credentials`
(plain clients and clients bound to a system user) and only when a context is requested.

Enable it only when every global grant of that client (or its system user) means "every context".
A self-context entitlement (for example `profile.self`) reads an empty context as "the holder's own id" and
narrowing it would point it at another context.

## Limits

A resource server that turns an entitlement into a global role (for example an entitlement whose
role is `administrator`) still does so for a restricted token. Do not grant such entitlements to an
identity whose tokens are handed to a less trusted party.

See the [filter](../../src/sts/Grants/EntitlementContextRestriction.cs),
[audit handler](../../src/sts/Grants/EntitlementKeyAudit.cs),
[filter tests](../../src/tests/EntitlementContextRestrictionTests.cs) and
[audit tests](../../src/tests/EntitlementContextRestrictionTests.Audit.cs).
