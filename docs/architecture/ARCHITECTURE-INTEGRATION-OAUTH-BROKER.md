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

Each provider is one descriptor
([catalog](../../src/sts/Integrations/IntegrationOAuthProviderCatalog.cs)). The provider registry,
the authentication scheme of a broker-only provider, its redirect path and the names of its
secrets are all derived from it, so the providers cannot drift apart.

| Kind | Scheme registered by | Offered on the sign-in page |
|---|---|---|
| Sign-in provider (Google, GitHub, Facebook) | its sign-in package; the scheme exists only while its credentials resolve | yes |
| Broker-only provider (GitLab, Discord, plugins, configuration-only) | the descriptor, with no display name | no |

Where a broker-only provider can come from, in precedence order (a later source never redefines a
provider an earlier one describes, and never its endpoints):

1. **Plugins compiled into the server**: GitLab and Discord, each an
   `IIntegrationProviderPlugin`.
2. **Plugins loaded from a directory** (see below).
3. **Configuration only**: a section naming two `https` endpoints, in the node's configuration or
   in the Vault.

Settings every provider accepts under `ExternalProviders:<Name>`:

| Key | Effect |
|---|---|
| `Enabled` | The provider is available only when enabled and both secrets are present. |
| `AdditionalScopes` | Scopes added to the browser redirect only; never required of a stored grant. |
| `AuthorizationParameters` | Extra query parameters of the authorization request. The protocol's own (`client_id`, `redirect_uri`, `state`, `scope`, PKCE, `response_type`) cannot be replaced. |
| `AccessHeaders` | Headers handed out with the access token by `/access`. |

Two earlier keys keep working by being translated into those: Google's `ProjectId` (the
`X-Goog-User-Project` header) and Discord's `BotPermissions` (scope `bot` plus `permissions`).

A provider's name is letters and digits, up to 32. In lowercase it is the public id, the redirect
path `/signin-<id>` and part of the secret names
`identity/external-providers/<id>/client-id` and `…/client-secret`. Names of sign-in providers
that are not integration providers (for example `Facebook`) are reserved.

### Adding a provider while the server runs

Every node recomputes its providers on a timer (`IntegrationProviders:RefreshSeconds`, default
60, minimum 10; `0` disables) and on demand. A refresh re-reads the sources, replaces the
registry's snapshot and makes the broker-only schemes follow it: **added** when a provider becomes
available, **rebuilt** when its credentials or settings change, **removed** when it goes away.
Startup still registers what the node's own configuration and environment describe, so a node
that cannot reach its database starts with the same providers as before.

**A plain OAuth 2.0 provider needs no code, no file on the nodes and no restart.** Write three
entries in the Vault's global context:

| Entry | Value |
|---|---|
| `identity/integration-providers/example` | the definition, as JSON (below) |
| `identity/external-providers/example/client-id` | the application's client id |
| `identity/external-providers/example/client-secret` | its client secret |

```json
{
  "Name": "Example",
  "Enabled": true,
  "DisplayName": "Example",
  "AuthorizationEndpoint": "https://auth.example.com/oauth/authorize",
  "TokenEndpoint": "https://auth.example.com/oauth/token",
  "Scopes": [ "read" ]
}
```

- Register `https://<identity host>/signin-example` as the redirect at the provider.
- The definition has the keys of an `ExternalProviders:Example` section and overlays the node's
  configuration for that provider. `Name` only restates the casing. Credentials are never read
  from a definition.
- A definition for a built-in provider can switch it on and set its settings (for example
  `{"Enabled": true, "BotPermissions": "…"}`), never its endpoints.
- Secrets are resolved from the environment first (`SUFFICIT_SECRET_…`), then from the Vault, so
  a rotated Vault secret takes effect at the next refresh.
- Writing to the Vault's global context is what adds a provider, so that capability is as
  sensitive as the server's own configuration.
- A Vault that cannot be read keeps its last contribution: an outage never removes a provider.

The same section in the node's configuration file works too, with the secrets in the
environment; that path needs the file on each node.

### Plugins loaded from a directory

A provider with behaviour of its own (a setting of its own translated into scopes, parameters or
headers) is an `IIntegrationProviderPlugin`
([contract](../../src/application/Sufficit.Identity.Application.Abstractions/Integrations/IIntegrationProviderPlugin.cs)):
a class with a public parameterless constructor returning `IntegrationProviderDefinition` values.
A plugin only describes providers; the server derives ids, schemes, redirect paths and secret
names, runs the consent and keeps the grants.

```json
"IntegrationPlugins": {
  "Directory": "/opt/identity/plugins",
  "Allowed": { "Example.Provider.dll": "<sha-256 of the file, in hex>" }
}
```

A plugin runs inside the identity server, with everything the server can reach. Therefore:

- only a file listed in `Allowed` whose content matches the pinned SHA-256 is loaded, and the
  bytes that were hashed are the bytes that are loaded;
- a file or directory that anyone but its owner can write is refused;
- the allow-list is read from the node's configuration only, never from the Vault;
- a file that leaves the list, or whose pin changes, is unloaded at the next refresh.

A plugin references only the contract assembly; every other dependency resolves from the server.

### Operating it

| Call | Capability | Answer |
|---|---|---|
| `GET /api/integration-providers` | `identity.maintenance.read` | Providers of this node (source, kind, availability, whether the scheme is registered) and its last refresh. |
| `POST /api/integration-providers/refresh` | `identity.maintenance.manage` | Recomputes this node now and reports schemes added, rebuilt and removed, and the state of each plugin file. |

Both describe one node; the others follow on their own timer. Neither answer carries a credential.

Delivery record: [integration providers as runtime plugins](../activities/202612040018-integration-provider-plugins.md).

Sign-in providers keep their compiled-in registration, because signing in with them involves
account-linking and e-mail-verification rules that live in the server; a sign-in provider cannot
be added as a plugin or from a Vault definition. Their **credentials** follow the same rule as
every other provider: the node's secret boundary first, then
`identity/external-providers/<google|github|facebook>/client-id` and `client-secret` in the
Vault's global context. An enabled sign-in provider is offered on the sign-in page only while both
credentials resolve; the scheme is added, rebuilt on rotation and removed by the same refresh.

The first refresh runs while the server starts, before it accepts requests and bounded to 15
seconds, so a deployment that keeps provider credentials only in the Vault offers its providers
from the first request. If the Vault cannot be read then, the providers whose credentials are
only there stay absent until a later refresh succeeds.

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
