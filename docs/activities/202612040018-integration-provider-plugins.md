# Integration providers as runtime plugins

Delivered on 2026-12-04. Converted from `docs/plans/PLAN-INTEGRATION-PROVIDER-PLUGINS.md`, opened
on 2026-12-03 at the owner's request to implement all three steps.

Reference: [integration broker](../architecture/ARCHITECTURE-INTEGRATION-OAUTH-BROKER.md#one-model-for-every-provider).

## Goal

An operator adds, changes or removes an integration provider without rebuilding the server and
without restarting it.

## Scope

Integration (broker) providers: the OAuth 2.0 applications through which a person authorizes a
third-party service and whose grant the broker keeps in that person's Vault.

Out of scope, by decision: **sign-in** providers. Google, GitHub and Facebook are also ways to sign
in, with account-linking and e-mail-verification rules that live in the server. They keep their
compiled-in registration; only the integration side of Google and GitHub goes through the common
model.

## What was delivered

| Commit | Content |
|---|---|
| `b8e40db5` | One descriptor per provider; configuration-only providers; common settings (`AdditionalScopes`, `AuthorizationParameters`, `AccessHeaders`). |
| `f87127cb` | Plugin contract, directory loader, runtime, management API. |

1. **Plugin contract.** `IIntegrationProviderPlugin` and `IntegrationProviderDefinition` in
   `Sufficit.Identity.Application.Abstractions` (no dependency). A plugin only describes
   providers; the server derives id, scheme, redirect path and secret names from the provider's
   name. GitLab and Discord are plugins compiled into the server.
2. **Directory loader.** `IntegrationPlugins:Directory` and `IntegrationPlugins:Allowed` (file
   name to SHA-256). Only a pinned file whose content matches is loaded, from the bytes that were
   hashed, into a collectible load context. A file or directory others can write is refused. The
   allow-list is read from the node's configuration only.
3. **Runtime.** `IntegrationProviderRuntime` recomputes the provider set on a timer
   (`IntegrationProviders:RefreshSeconds`, default 60) and on demand, from the node's
   configuration, the plugins and the Vault's global entries
   `identity/integration-providers/<name>` (definition) and
   `identity/external-providers/<id>/client-id|client-secret` (credentials, after the environment).
   Broker-only schemes are added, rebuilt and removed to follow it. Startup still registers what
   the node's configuration and environment describe.
4. **Management API.** `GET /api/integration-providers` (`identity.maintenance.read`) and
   `POST /api/integration-providers/refresh` (`identity.maintenance.manage`).

Decisions taken on the way:

- The contract lives in the existing abstractions project instead of a new one: no new project,
  no lock-file change, and plugins reference an assembly with no dependencies.
- Names of sign-in providers that are not integration providers (`Facebook` and others) are
  reserved: a provider called the same would claim the redirect path their sign-in handler
  answers.
- A definition in the Vault can switch a built-in provider on and set its settings, never its
  endpoints; a definition never carries credentials.
- A Vault that cannot be read keeps its last contribution, so an outage never removes a provider.
- The environment stays the first source of credentials. The plan's rollout step "move the Discord
  credentials' source of truth to the live path" was **not** done on purpose: with the variables
  in place a node offers Discord at startup even when the Vault is unreachable. The same values
  are also in the Vault.

## Validation

- Full suite: 2353 passed, 0 failed, 20 skipped. Release build of the solution with warnings as
  errors: clean.
- New tests: `IntegrationOAuthProviderCatalogTests`, `IntegrationProviderPluginLoaderTests`
  (pinned file loaded; changed, unlisted, misnamed and writable files refused; unload),
  `IntegrationProviderRuntimeTests` (a provider added, rotated and removed on a running server;
  the real consent redirect through a scheme added at runtime; a built-in provider switched on but
  not redefined; the management API never showing a credential).

## Rollout

Revision `f87127cb` on the three nodes on 2026-12-04, one at a time, the standby node first. After
each: revision, readiness, the four existing providers (Google, GitHub, GitLab, Discord) still
offered, the sign-in page answering, no error in the service log.

Production proof of the runtime, with a throwaway provider `selfcheck` written to the Vault's
global context and nothing else:

| Step | Result |
|---|---|
| Before | not offered on any node |
| Definition and two secrets written | offered by one node after 40 s, by all three after 80 s |
| The three entries deleted | gone from all three nodes after 40 s |

Each node logged `added [SelfcheckIntegration]` and then `removed [SelfcheckIntegration]`. No
service was restarted. The existing providers were offered throughout and after.

Production proof of the directory loader, on the standby node only, with a throwaway plugin
file `PluginCheck.Provider.dll` (one provider, endpoints on a name that never resolves) and its
provider enabled through the Vault. The service was never restarted (active since 00:10 that day).

| Step | Result |
|---|---|
| File on disk, provider enabled, file **not** allow-listed, 90 s | never offered |
| Allow-listed with its SHA-256 | loaded and offered after 60 s; the other two nodes, without the file, never offered it |
| Pin changed to a hash that does not match | unloaded, `hash_mismatch`, gone after 40 s |
| Right pin again | loaded and offered after 60 s |
| File made group-writable, right pin | refused, `writable`, not offered after 100 s |

Afterwards the allow-list entry, the file, its folder and the Vault entries were removed; the
node's settings were compared equal to the copy taken before the test, and the three nodes were
back to the four existing providers with no error logged.

The management API was called on a production node with a service credential that lacks the
maintenance capability and answered 403.

## Authorized management calls in production (2026-12-04)

Exercised on each node's local listener with a temporary management token holding
`identity.maintenance.read` and `identity.maintenance.manage`:

- `GET /api/integration-providers` answered 200 on the three nodes with the same four entries:
  `discord` (plugin, broker), `gitlab` (plugin, broker), `github` and `google-workspace`
  (built-in, sign-in); all available with their scheme registered, the last refresh reporting a
  successful Vault read. No client identifier, secret or token appears in the answer.
- `POST /api/integration-providers/refresh` answered 200 with a new refresh time and no scheme
  added, rebuilt or removed.
- On one node the same call first answered 400 with an empty body when sent without a body and
  without `Content-Length`. The cause was that node's nginx site, not the application: it lacked
  `proxy_http_version 1.1` (present in `helpers/nginx-identity.conf`), so the request was
  forwarded as HTTP/1.0 and refused before reaching any controller. The directive was added to
  both proxied locations of that site and nginx reloaded; a bodyless POST now reaches the
  application there as on the other nodes, and the authorized bodyless refresh answers 200.
- The same directive was then added wherever a proxied Identity location lacked it: the two
  locations of that node's mutual-TLS site, and seven of eight locations on a second node (only
  `location /` had it, so the management call was unaffected there, but a bodyless POST to the
  token endpoint got an empty 400 instead of the application's JSON error). On that second node
  `sites-enabled` holds a copy, not a link; both copies were updated and are identical. Each
  change added lines only, passed `nginx -t` and was followed by a 200 from discovery. The third
  node already matched `helpers/nginx-identity.conf`.

## Discord credentials moved to the global Vault (2026-12-04)

The Discord client id and secret had been placed in each node's environment file to make the
provider available before runtime providers existed. With the runtime reading
`identity/external-providers/<id>/client-id` and `client-secret` from the global Vault, the two
environment lines were removed on the three nodes, one node at a time, and the service restarted.
On each node the provider was unavailable only until the first refresh (9 to 12 seconds after the
restart) and then answered as before; the process environment holds no Discord credential, and
the public endpoint answered consistently afterwards.

## Every provider credential in the global Vault (2026-12-04, commit `3c059067`)

The owner's rule is that credentials live in the global Vault, not in a file on each node. GitLab
could follow Discord as it was; the sign-in providers (Google, GitHub, Facebook) could not,
because their schemes were registered at startup from the environment only.

- Code: an enabled sign-in provider registers its handler and options regardless of credentials;
  the options read the credentials from the node's secret boundary first and then from the Vault,
  and the scheme exists only while both resolve (added, rebuilt on rotation, removed by the
  provider refresh). The first refresh now runs while the server starts, bounded to 15 seconds.
  Test: `A_sign_in_provider_follows_credentials_kept_only_in_the_Vault`; the full suite passed
  (2354 passed, 20 skipped). The browser suite's one failure needs a server on `localhost:5001`
  and is unrelated.
- Vault: the eight values (client id and secret of Google, GitHub, GitLab and Facebook) were
  copied from the running process to `identity/external-providers/<id>/client-id|client-secret`
  in the global context by a script on a node, and each was read back and compared by digest. No
  value was printed. All three nodes held identical values.
- Rollout: build `3c059067` on the three nodes. Then, one node at a time, the eight lines were
  removed from the environment file and the service restarted. On each node the first answered
  login page already listed Google, GitHub and Facebook; each challenge redirected to its
  provider with a client id whose digest equals the one seen before the change; the four broker
  providers answered as before; the process environment holds no provider credential. The log
  shows the first refresh before `Now listening`, which also closed the short window in which
  Discord was missing after a restart.
- A real browser on the public login page showed the three sign-in buttons, no console error and
  no failed request.

What remains in the environment file are the secrets the server needs before it can read the
Vault or that are not provider credentials: the database and cache connection strings, the Vault
key and certificate passwords, the human-verification and abuse-protection keys and the message
broker password.

## Limitations

- Sign-in providers cannot be added as plugins or at runtime.
- Each node converges on its own timer; the management refresh acts on the node that answers.
- A third party building a plugin needs the contract assembly, which is not published as a
  package yet.
