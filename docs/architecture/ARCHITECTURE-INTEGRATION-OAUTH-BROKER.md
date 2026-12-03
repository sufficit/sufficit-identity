# Integration OAuth broker

Sufficit Identity brokers third-party OAuth for integrations of trusted first-party clients so
an end user never handles access tokens, client secrets, or provider project
configuration.

## Boundary

The API under `/api/integrations/oauth` uses two authorization boundaries:

- `status`, `authorize`, `access`, and `disconnect` require the
  `sufficit-identity-mcp` policy (`identity.mcp` scope). Their authenticated
  `sub` is the only selector for personal Vault storage.
- `start` and `callback` are browser endpoints. They accept only a 15-minute
  Data Protection ticket bound to `sub`, provider, and a random nonce. They do
  not accept bearer tokens or caller-selected Vault contexts.

Pending flow material is encrypted under
`integrations/oauth/pending/<nonce>` in `user-<sub>`. Final provider tokens are
encrypted under `integrations/oauth/tokens/<provider>` in the same context.
Callback URLs and logs never carry provider or Sufficit tokens.

## Providers

- **Google Workspace** reuses the Google external provider app already managed
  by Identity. The broker requests offline access and explicit consent for
  the scopes needed by all eight official Workspace MCP services (Gmail,
  Drive, Docs, Sheets, Slides, Calendar, Chat and People), then moves the
  external-cookie tokens into the personal Vault. `ProjectId` supplies
  `X-Goog-User-Project` to the official Workspace MCP endpoints. Stored grants
  missing any newly required scope are marked disconnected so the next normal
  connect action renews them.
- **GitHub** follows the same static-provider flow when a central GitHub OAuth
  app is enabled. Without that app the API reports `available=false`; clients
  must not offer a PAT fallback.
- **GitLab** uses a central confidential OAuth application owned by Identity,
  requests only `api`, and applies PKCE in addition to client authentication.
  GitLab.com's advertised Dynamic Client Registration endpoint is unsuitable
  for this REST integration: physical-device validation showed that it creates
  an MCP-only application even when registration requests only `api`. The
  central client credentials remain in the server secret boundary; each user
  token remains isolated in that user's personal Vault.
- **Discord** uses a central confidential OAuth application owned by Identity,
  requests only `identify guilds` for the person, and applies PKCE. It is
  broker-only (never a sign-in method). When the deployment sets
  `ExternalProviders:Discord:BotPermissions` to a permission bit set, the same
  consent also asks Discord to add the application's bot to a server the person
  chooses: the `bot` scope and `permissions` are added to the browser redirect
  only, never to the scopes a stored grant must carry. The bot's own token is
  not handled by Identity.

The `/access` endpoint refreshes an expiring provider token server-side and
returns only the HTTP headers needed by the authenticated caller's transport.
Provider client secrets never leave Identity.

## One model for every provider

Each provider is one `IntegrationOAuthProviderDescriptor`
([catalog](../../src/sts/Integrations/IntegrationOAuthProviderCatalog.cs)). The provider registry,
the authentication scheme of a broker-only provider, its redirect path and the names of its
secrets are all derived from the descriptor, so the providers cannot drift apart.

| Kind | Scheme registered by | Offered on the sign-in page |
|---|---|---|
| Sign-in provider (Google, GitHub) | its sign-in package | yes |
| Broker-only provider (GitLab, Discord, configuration-only) | the descriptor, with no display name | no |

Settings every provider accepts under `ExternalProviders:<Name>`:

| Key | Effect |
|---|---|
| `Enabled` | The provider is available only when enabled and both secrets are present. |
| `AdditionalScopes` | Scopes added to the browser redirect only; never required of a stored grant. |
| `AuthorizationParameters` | Extra query parameters of the authorization request. The protocol's own (`client_id`, `redirect_uri`, `state`, `scope`, PKCE, `response_type`) cannot be replaced. |
| `AccessHeaders` | Headers handed out with the access token by `/access`. |

Two earlier keys keep working by being translated into those: Google's `ProjectId` (the
`X-Goog-User-Project` header) and Discord's `BotPermissions` (scope `bot` plus `permissions`).

### Adding a provider

**A plain OAuth 2.0 provider needs no code.** Declare it in configuration and provide its two
secrets; the server registers the scheme at startup:

```json
"ExternalProviders": {
  "Example": {
    "Enabled": true,
    "DisplayName": "Example",
    "AuthorizationEndpoint": "https://auth.example.com/oauth/authorize",
    "TokenEndpoint": "https://auth.example.com/oauth/token",
    "Scopes": [ "read" ]
  }
}
```

- id: the section name in lowercase (`example`); letters and digits only, up to 32.
- redirect to register at the provider: `https://<identity host>/signin-example`.
- secrets: `identity/external-providers/example/client-id` and `…/client-secret`
  (`SUFFICIT_SECRET_IDENTITY_EXTERNAL_PROVIDERS_EXAMPLE_CLIENT_ID` / `…_CLIENT_SECRET`).
- both endpoints must be `https`; a section cannot redefine a built-in provider.
- optional: `UserInformationEndpoint`, `UsePkce` (default `true`) and the settings above.

**A provider with behaviour of its own** (a consent rule, a translated setting, also a sign-in
method) gets a descriptor in the catalog instead; nothing else has to be edited.

## Delegates

A provider authorization belongs to the person, so by default every delegated credential of
theirs (an executor acting for them, RFC 8693) may read its status and obtain access through the
broker. The owner can instead name the delegates allowed for one provider:

| Call (owner only, Identity MCP scope) | Effect |
|---|---|
| `GET /api/integrations/oauth/delegates?provider=<id>` | `{ provider, restricted, delegates }` |
| `PUT /api/integrations/oauth/delegates?provider=<id>` with `{ "delegates": ["<uuid>", …] }` | Replaces the list. An empty list means no delegate. |
| `DELETE /api/integrations/oauth/delegates?provider=<id>` | Removes the restriction. |

A delegate is identified by the label of its credential (`dcred_label` in its access token).
For a delegate left out, `/status` answers `connected: false` and `/access` answers
`authorization_required`: the same answers a person who never connected the provider gets, and
no credential. The owner's own sessions carry no label and are never restricted. A delegate
cannot change the list, whatever scope it holds, and an unreadable list fails closed.

The broker's records live in the person's Vault context under `integrations/oauth/` (tokens,
pending flows and this list). The personal Vault API and the Vault MCP tools refuse that
namespace to every delegate, allowed or not: a delegate reaches a provider through the broker,
never by reading the stored token (which includes the provider's refresh token).

## Return contract

The browser is sent back to `<native return URI>?integration=<provider>&status=<status>`.
The callback is not a value Identity knows: it is resolved against the
`native_return_uris` the *calling client* registered, and a caller-supplied URL
that matches no registration is refused with `400 return_uri_not_registered`.
See [ARCHITECTURE-NATIVE-RETURN-URIS](ARCHITECTURE-NATIVE-RETURN-URIS.md). This
keeps the open-redirect boundary closed and lets Android/iOS resume the app
without putting tokens in the custom URI.
