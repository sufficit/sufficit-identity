# Context-restricted tokens

A service that holds entitlements for many contexts can ask for a token that reaches only one of
them, for example to hand an AI agent serving one customer a token it cannot use on another.

Add `entitlement_context=<context id>` to the token request. It works with:

- `client_credentials` (plain clients and clients bound to a system user);
- token exchange (`urn:ietf:params:oauth:grant-type:token-exchange`).

```http
POST /connect/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=...&client_secret=...&scope=...&entitlement_context=6f1c...
```

## What the token keeps

- Entitlements (`entitlements` and the legacy `directive`) whose context is **exactly** the requested
  id. Values packed as a JSON array are filtered element by element.
- Every other claim (subject, name, scopes, resources, `act`).

## What is removed

- Entitlements of every other context.
- Global entitlements (empty context `000…0`): a resource server reads them as "every context".
- Every role claim (`role`, the Microsoft role URI, `roles`): roles are not tied to a context.

The restriction only removes; it never adds a grant. A context without grants yields a valid token
with no entitlements, which resource servers refuse. A missing, malformed, repeated or empty
(`000…0`) value is refused with `invalid_request`.

## Limits

A resource server that turns an entitlement into a global role (for example an entitlement whose
role is `administrator`) still does so for a restricted token. Do not grant such entitlements to an
identity whose tokens are handed to a less trusted party.

Implementation: `src/sts/Grants/EntitlementContextRestriction.cs`; tests:
`src/tests/EntitlementContextRestrictionTests.cs`.
