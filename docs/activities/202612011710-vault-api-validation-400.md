# Vault API validation answers 400

## Scope

`PUT /api/vault/secrets/{name}` answered `500` without a body when the secret store
rejected the request: a value above 16384 characters, an empty value, a name without
a namespace separator, an invalid context or an expiration in the past. Found while a
consumer stored a 16.7 KiB base64 file: the caller could not tell a limit from an
outage.

## Cause

`VaultBackedSecretStore` validates with `ArgumentException`. `ManagementExceptionFilter`
maps only Management exceptions, so the argument error reached the pipeline as an
unhandled failure.

## Change

- `VaultSecretArgumentFilterAttribute` on `VaultSecretsController` turns
  `ArgumentException` into `400` problem details with `reasonCode`
  `vault_secret_invalid`, `field` (the rejected parameter) and `correlationId`.
- The mapping is scoped to the Vault controller. Other callers of the store (MCP tools,
  client secret references, browser reveal) already catch `ArgumentException`
  themselves and are unchanged; the store keeps its exception type.
- The 16384-character limit is unchanged and now documented in
  [RUNBOOK-VAULT.md](../runbooks/RUNBOOK-VAULT.md#consumo-remoto-consolidação-2026-08).

## Validation

`VaultSecretArgumentFilterTests`: oversized value answers 400 with reason and field,
other failures stay unhandled, the controller declares the filter.

## Delivery

Revision `2be17176` deployed to the three application nodes on 2026-12-01, one at a
time (readiness 200 on each, discovery and sign-in page 200 through the public name).
In production a 16385-character value now answers `400` with
`reasonCode: vault_secret_invalid` and `field: value`; nothing was stored.
