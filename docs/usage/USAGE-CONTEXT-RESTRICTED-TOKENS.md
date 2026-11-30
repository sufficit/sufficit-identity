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

grant_type=client_credentials&client_id=...&client_secret=...&scope=...&entitlement_context=6f1c...&entitlement_keys=telephonyclient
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

The restriction only removes; it never adds a grant. A context without grants yields a valid token
with no entitlements, which resource servers refuse. A missing, malformed, repeated or empty
(`000…0`) context, or an empty or malformed key list (more than 32 keys, or a key containing `:`),
is refused with `invalid_request`.

## Narrowing global grants (opt-in per client)

By default a global grant (`key:000…0`) is dropped from a context-restricted token. A client whose
registration carries `"identity:client:entitlement-narrow-global": true` gets it narrowed instead:
`telephonyclient:000…0` with `entitlement_context=<A>` becomes `telephonyclient:<A>`. A global grant
already covers every context, so this is still attenuation. It applies to `client_credentials`
(plain clients and clients bound to a system user) and only when a context is requested.

Enable it only when every global grant of that client (or its system user) means "every context".
A self-context entitlement (for example `aiuser`) reads an empty context as "the holder's own id";
narrowing it would point it at another context.

## Limits

A resource server that turns an entitlement into a global role (for example an entitlement whose
role is `administrator`) still does so for a restricted token. Do not grant such entitlements to an
identity whose tokens are handed to a less trusted party.

Implementation: `src/sts/Grants/EntitlementContextRestriction.cs`; tests:
`src/tests/EntitlementContextRestrictionTests.cs`.
