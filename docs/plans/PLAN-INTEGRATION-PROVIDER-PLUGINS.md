# PLAN — Integration providers as runtime plugins

Status: checkpoints 1 to 4 implemented on 2026-12-04; rollout (5) pending.

[Index and delivery rules](PLAN-IDENTITY.md) ·
[Integration broker](../architecture/ARCHITECTURE-INTEGRATION-OAUTH-BROKER.md)

## Goal

An operator adds, changes or removes an integration provider without rebuilding the server and
without restarting it. Three steps, each usable on its own.

## Scope

Integration (broker) providers: the OAuth 2.0 applications through which a person authorizes a
third-party service and whose grant the broker keeps in that person's Vault.

Out of scope: **sign-in** providers. Google, GitHub and Facebook are also ways to sign in, with
account-linking and e-mail-verification rules that live in the server. They keep their compiled-in
registration; only the integration side of Google and GitHub is described through the common
model.

## Design

### 1 · Plugin contract

`IIntegrationProviderPlugin` (in `Sufficit.Identity.Application.Abstractions`, which has no
dependency) returns `IntegrationProviderDefinition` values: endpoints, scopes and the common
settings, plus an optional adaptation from deployment settings. The server turns each definition
into its internal descriptor, so a plugin cannot pick its id, scheme, redirect path or secret
names: they are derived from the provider's name, exactly as for a configuration-only provider.
GitLab and Discord become plugins compiled into the server, as the proof of the contract.

### 2 · Plugins loaded from a directory

`IntegrationPlugins:Directory` plus `IntegrationPlugins:Allowed`, a map of file name to SHA-256.
Only a listed file whose content matches its pinned hash is loaded, into its own load context. A
file that is group- or world-writable is refused. Nothing is ever loaded because it merely sits in
the directory, and the allow-list is read from the node's configuration only (never from the
Vault): loading code stays a node-level operator decision.

### 3 · Runtime

- **Provider set recomputed while running** (`IntegrationProviderRuntime`): built-in sign-in
  descriptors, built-in plugins, directory plugins and configuration-only providers.
- **Definitions and settings from the Vault**: global entries named
  `identity/integration-providers/<Name>` hold a JSON object with the same keys as an
  `ExternalProviders:<Name>` section and overlay the node's configuration. A provider can be added
  to every node by writing one entry; a built-in provider's endpoints still cannot be redefined.
- **Secrets resolved live**: environment first (today's behaviour), then the Vault global entries
  `identity/external-providers/<id>/client-id` and `…/client-secret`.
- **Schemes follow the provider set**: a broker-only scheme is added when its provider becomes
  available, rebuilt when its credentials or settings change, and removed when the provider goes
  away. Startup keeps registering what the node's configuration and environment already describe,
  so a node that cannot reach its database still starts with the same providers as today.
- **Convergence**: each node refreshes on a timer (`IntegrationProviders:RefreshSeconds`, default
  60; 0 disables) and on demand through the management API.

### Management API

| Call | Capability | Effect |
|---|---|---|
| `GET /api/integration-providers` | `identity.maintenance.read` | Providers of this node: source, availability, scheme state. |
| `POST /api/integration-providers/refresh` | `identity.maintenance.manage` | Recomputes this node now. |

## Checkpoints

- [x] **1 · contract — 2026-12-04** — interface and definition; GitLab and Discord as compiled-in plugins;
  stable-contract tests for ids, schemes, redirect paths and secret names.
- [x] **2 · directory loader — 2026-12-04** — allow-list by hash, permission check, isolation; tests for a
  matching file, a changed file, an unlisted file and a writable file.
- [x] **3 · runtime — 2026-12-04** — Vault overlay, live secrets, scheme add/rebuild/remove, timer, management
  API; tests that add, rotate and remove a provider on a running server.
- [x] **4 · documentation — 2026-12-04** — [broker architecture](../architecture/ARCHITECTURE-INTEGRATION-OAUTH-BROKER.md#adding-a-provider-while-the-server-runs).
- [ ] **5 · rollout** — deploy the three nodes, verify the existing providers, move the Discord
  credentials' source of truth to the live path, record the activity.

## Acceptance

On a running node: writing one Vault definition and two Vault secrets makes a new provider
available within the refresh interval; rotating its secret takes effect without a restart;
deleting the definition removes its scheme. A plugin file whose hash is not pinned never runs.
Google, GitHub, GitLab and Discord behave as before.
